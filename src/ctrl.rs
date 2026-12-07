// Per-link rate controller (data-plane-spec §3): the single rate decision
// point. BBR-class:
//   bw       = max over the last 10 rounds of the receive rate, measured on
//              the receiver's clock over ~one min_rtt of ACK-reported bytes
//   min_rtt  = 10 s windowed minimum
//   Startup  pacing gain 2.0, exits after three rounds of < 25% bw growth,
//            or at once when the forward one-way delay shows a queue
//   Drain    pacing gain 0.5 until inflight <= BDP
//   ProbeBW  gain cycle 1.25 / 0.75 / 1.0 x6, one min_rtt per phase, except:
//            a probe stops once it has pushed its queue budget (20 ms at
//            bw, doubling while probes find bandwidth) and the 0.75 phase
//            runs on until inflight <= BDP (at most two min_rtt)
//   cwnd     = 2 x BDP (inflight cap)
// App-limited rule (as in BBR): a sample taken while the sender had nothing
// queued says nothing about the link, so it may raise the estimate but never
// lower it, and rounds made only of such samples neither age the max filter
// nor count towards Startup's full-pipe check. Without it a tunnel carrying
// TCP collapses its estimate to whatever TCP offered during a stall (bench
// S2c), and pacing then throttles TCP's recovery.
// Pure logic: the sender thread feeds it sends, RTT samples and ACK counters.

use std::collections::VecDeque;

use crate::util::Rng;

const STARTUP_GAIN: f64 = 2.0;
const DRAIN_GAIN: f64 = 1.0 / STARTUP_GAIN;
const CYCLE: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const BW_ROUNDS: usize = 10;
const MIN_RTT_WIN_US: u64 = 10_000_000;
const INIT_RTT_US: u64 = 100_000;
const PROBE_QUEUE_US: f64 = 20_000.0;
/// Idle longer than this (no bulk of ours on the link) and the estimate is
/// history: restart from IDLE_SEED of it in Startup.
const IDLE_RESET_US: u64 = 5_000_000;
const IDLE_SEED: f64 = 1.0 / 8.0;

/// Loss response (BBRv2's bw_lo), tuned by LossResp (config rate_*): a
/// round that carried our data and lost `excess` or more beyond the path's
/// own loss (the least of the last LO_HIST rounds) sets a ceiling on the
/// estimate at what it delivered, but at most `backoff` below the current
/// one; Startup ends there. A round that delivers near the ceiling and loses
/// no more than the recent floor plus LO_SLACK raises it by `regrow`, until
/// it no longer binds; after `release` rounds without a cut it goes.
/// Random loss alone never triggers it (bench S2e/S2t 8%, S2h 12%), a
/// policer or an overshoot does (bench S2x: Startup at 2x into 60 Mbps lost
/// 58%, the max filter then held 87 and kept losing 30% while the streams
/// recovered).
const LO_SLACK: f64 = 0.02;
const LO_HIST: usize = 10;
/// A round needs this many loss samples (256 frames each) to cut: at a few
/// Mbps one sample spans several rounds and says little about this one
/// (bench S6_: cut to 2-4 Mbps during Startup, the path kept its 2-5% and
/// never let the ceiling grow, the download held at ~1 Mbps for 20 s).
const LO_SAMPLES: u32 = 2;
/// Most of the path's own loss pacing sends on top of the estimate.
const MAX_COVER: f64 = 0.3;
/// fec_loss before the link's first loss sample (cfg loss_prior_pm)
#[cfg(test)]
const LOSS_PRIOR: f64 = 0.01;
/// Restart share when only the other direction's rate is known.
const RESTART_HINTED: f64 = 1.0 / 8.0;
/// How long a cut's level bounds the idle restart.
const LO_MEMORY_US: u64 = 60_000_000;
/// The ceiling regrows `regrow_fast` a clean round after a cut: a burst of
/// the line's own loss (e.g. a second of 25% at 40 Mbit) cuts it round by
/// round, and at 4% a round recovery takes several seconds. A cut within this
/// many rounds of the last, after regrowing past it, to no more than
/// LO_POLICER_SHARE above it, is a policer's rate coming back: `regrow` from
/// there for LO_MEMORY_US. A policer then costs one round over its rate once.
const LO_POLICER_ROUNDS: u64 = 32;
const LO_POLICER_SHARE: f64 = 1.3;
/// ... and only after a cut on a round that lost this much beyond the
/// path's own: an overshoot or a policer loses 3-10% a round and its cut
/// sits near the rate the path carries; regrown fast there the probes went
/// over it again and again (bench S2j, a 300 ms buffer and 1% loss: upload
/// 32.6 -> 25.9 Mbps; S2x policer 57 -> 55)
const LO_BIG_LOSS: f64 = 0.12;
/// ... on a path whose own loss is at most this: on one losing 30% a round
/// of 40% is its spread, not a burst, and regrown fast the link took more
/// than it carried, its repairs held the in-order stream of both links
/// (lab, two links, eth0 down 30% lost: download under 21 Mbps in 7 of 24
/// rounds against 1, both rounds of a trial low twice)
const LO_BIG_FLOOR: f64 = 0.05;
/// Standing-queue response: the forward queue a whole round never got below
/// (its least one-way delay over the least of BASE_OWD_WIN_US) over
/// max(DQ_MIN_US, min_rtt / 2) puts a ceiling on inflight at what the round
/// delivered times its RTT without that queue, plus half the trigger as
/// queue. It follows the delivery rate, doubles when the queue is gone while
/// the ceiling held us, and goes after `release` rounds without a trigger.
/// The max filter keeps a swinging link's fast phase for 10 rounds and the
/// 10 s min_rtt rises with the queue it measures: with nothing to stop it, a
/// deep-buffered cellular modem's queue can grow to several seconds and drag
/// aggregate throughput below the primary link alone.
const BASE_OWD_WIN_US: u64 = 30_000_000;
const DQ_MIN_US: u64 = 100_000;
/// One-way delay samples that make a Startup's entry level.
const ENTRY_OWD_SAMPLES: usize = 4;
/// A probe that found room while the estimate sits under RESEARCH_SHARE of
/// what this direction carried backlogged within BEST_MEMORY_US starts
/// Startup again (capped near that level, as a restart is): ProbeBW grows
/// only a quarter per cycle, so recovering after an early delay-spike exit
/// would otherwise take many seconds. Not while the loss ceiling binds, nor
/// on a link whose rate swings (see begin_probe).
const RESEARCH_SHARE: f64 = 0.85;
/// How long an idle restart's base serves research as its reference
const RESTART_REF_US: u64 = 30_000_000;
const BEST_MEMORY_US: u64 = 300_000_000;
const SWING_MEMORY_US: u64 = 30_000_000;

/// A cut is a test of whose loss it was: when the LO_TEST_ROUNDS rounds after
/// it, sent at the lower rate, still lose `avg_excess` (and at least half the
/// excess that triggered it) beyond the path's own, the loss was the path's
/// rather than self-inflicted congestion. The cut is undone, it is no episode,
/// Startup goes on if it ended it, and for LINE_HOLD_ROUNDS only loss `excess`
/// beyond the level the test saw cuts. No test over LINE_LOSS_MAX (an overshoot
/// into a collapsed path loses more). A shallow cut tests too: a cut to what a
/// round of 10% random loss delivered takes off a tenth, and the line's own
/// loss never changes, whereas a rate slightly over a policer stops losing
/// right away.
const LO_TEST_ROUNDS: u32 = 4;
const LINE_HOLD_ROUNDS: u64 = 16;
const LINE_LOSS_MAX: f64 = 0.2;

/// A cut under test (see LO_TEST_ROUNDS).
#[derive(Debug, Clone, Copy)]
struct LoTest {
    round: u64,
    prior: f64,         // the path's own loss when it cut
    pre_loss: f64,      // the loss that cut
    prev_lo: f64,       // the ceiling before it
    prev_last: (f64, u64),
    pushed: bool,       // it began an episode
    startup: bool,      // it ended Startup
    ls: f64,            // loss samples since (sum, count, rounds)
    ln: u32,
    n: u32,
}

/// The loss response's knobs; the defaults suit bulk tests (speedtest,
/// iperf3 -P 4).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LossResp {
    /// loss beyond the path's own that cuts (fraction; 0 = never)
    pub excess: f64,
    /// most one cut takes off (fraction)
    pub backoff: f64,
    /// raise per round once loss is back to the path's own (fraction)
    pub regrow: f64,
    /// ... this much instead (fraction; 0 = `regrow` always) until a cut
    /// comes back near the last one after regrowing past it: a policer's
    /// rate (LO_POLICER_ROUNDS); then `regrow` for LO_MEMORY_US
    pub regrow_fast: f64,
    /// cwnd and Startup's pacing carry the path's own loss (path_cover)
    pub cover: bool,
    /// Startup never paces under the initial window (bw)
    pub start_floor: bool,
    /// a fresh link's Startup covers the loss seen so far (path_cover)
    pub start_cover: bool,
    /// inflight leaves out what was sent before the newest frame the peer
    /// acknowledged (on_acked_sent)
    pub rack: bool,
    /// rounds without a cut after which the ceiling goes (BBRv2 drops bw_lo
    /// every probe cycle; a policer cuts it again within a round or two)
    pub release: u64,
    /// after an idle spell Startup begins at this share of the last estimate
    pub restart: f64,
    /// rounds in a row that must lose `excess` beyond the path's own before
    /// a cut (1 = the first): random loss spikes for a round, a policer or
    /// an overshoot keeps losing
    pub rounds: u32,
    /// loss beyond the path's own, averaged over the last `avg_rounds`
    /// rounds, that cuts too (fraction; 0 = never): what a rate just over
    /// a policer's costs every round, too little for `excess`
    pub avg_excess: f64,
    pub avg_rounds: u32,
}

impl Default for LossResp {
    fn default() -> Self {
        LossResp { excess: 0.15, backoff: 0.30, regrow: 0.04, regrow_fast: 0.25, cover: true, start_floor: true, start_cover: true, rack: true, release: 16, restart: 0.5, rounds: 1, avg_excess: 0.04, avg_rounds: 4 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Startup,
    Drain,
    ProbeBw,
}

pub struct Ctrl {
    mss: f64,
    pub mode: Mode,
    // rtt
    pub srtt_us: u64,
    pub rttvar_us: u64,
    min_rtt_us: u64,
    min_rtt_stamp: u64,
    // bandwidth (bytes/s)
    round_max: VecDeque<f64>,
    cur_round_max: f64,
    // after an idle restart: the seed counts as one filter entry for
    // `seed_rounds` more admissible rounds; `last_real_bw` is the filter's
    // maximum over real samples, which every restart seeds from
    seed: f64,
    seed_rounds: usize,
    last_real_bw: f64,
    last_real_us: u64, // when last_real_bw last came from bulk (not a trickle)
    // the estimate (bytes/s) at the end of the last round in which we had
    // more to send than the path took (backlogged, not under-paced), and when
    backlog_bw: (f64, u64),
    // the highest such estimate within BEST_MEMORY_US, and when
    best_bw: (f64, u64),
    // what the last idle restart started from (bytes/s, when): a reference
    // for research while no backlogged estimate of the last minutes exists
    restart_ref: (f64, u64),
    // send time of the newest frame the peer acknowledged on this link
    acked_sent: u64,
    pub restartups: u64,
    /// bytes/s the peer lately delivered to us on this link (the engine's
    /// peak, halving every 30 s): a restart seeds from it too, so the first
    /// upload after a download does not start from its ACKs' rate
    pub rx_hint: f64,
    pub lr: LossResp,
    // per-round delivery (receiver bytes and clock at the round's start)
    // and loss (sum of samples, count)
    last_rx_ts: u64,
    round_rx0: (u64, u64),
    round_loss: (f64, u32),
    // loss response: the ceiling (INFINITY = none) and recent rounds' loss
    bw_lo: f64,
    lo_round: u64,
    lo_streak: u32,
    // the last ceiling a cut set, and when: what the path really carried
    lo_last: (f64, u64),
    // the last cut's (level, round), the ceiling regrown since, and until
    // when it regrows slowly (a policer found: LO_POLICER_ROUNDS)
    lo_cut: (f64, u64),
    lo_regrown: bool,
    lo_slow_until: u64,
    // the last cut came on a round that lost LO_BIG_LOSS beyond the path's own
    lo_big: bool,
    // when recent cut episodes began (a cut 4+ rounds after the previous)
    lo_episodes: VecDeque<u64>,
    lo_test: Option<LoTest>,
    // after an undone cut: until this round, loss under this level is the
    // path's own
    line_hold: (u64, f64),
    pub lo_undos: u64,
    // after an idle restart, Startup paces at most 1.25x the estimate from
    // before the idle (0 = no restart in progress)
    restart_cap: f64,
    // rounds in a row that delivered 10% over the restart cap
    cap_over: u32,
    loss_hist: VecDeque<f64>,
    // the last rounds' loss samples (sum, count) and delivery rate, for the
    // averaged trigger and the level a cut goes to
    lo_win: VecDeque<(f64, u32, f64)>,
    round_start_us: u64,
    pub rounds: u64,
    full_bw: f64,
    full_bw_cnt: u32,
    // probe cycle
    cycle_idx: usize,
    cycle_stamp: u64,
    // probe-up budget: extra queue (us at bw) one probe may push; doubles
    // while probes keep finding bandwidth, back to PROBE_QUEUE_US when not
    probe_extra_us: f64,
    probe_bw0: f64, // bw when the last probe began
    rng: Rng,
    // tx history (t_us, bytes, pkts), coalesced to >= 1 ms granularity
    tx_hist: VecDeque<(u64, u64, u64)>,
    pub tx_bytes: u64,
    pub tx_pkts: u64,
    // rx reports (receiver clock us, bytes)
    rx_hist: VecDeque<(u64, u64)>,
    pub rx_bytes: u64,
    pub rx_pkts: u64,
    // app-limited: deliveries up to this many tx bytes were sent with an
    // empty queue (0 = not app-limited)
    app_limited_mark: u64,
    round_ok: bool,      // round had an admissible sample
    round_limited: bool, // ... but every sample was app-limited
    round_queued: bool,  // inflight >= 1.5 x BDP seen this round (path queueing)
    round_lossy: bool,   // a loss sample >= 10% this round (policer: a full pipe with no queue)
    // our own bulk bytes (DATA/REPAIR/retx), cumulative and at round start:
    // a round that carried none says nothing about our pipe
    bulk_bytes: u64,
    round_bulk0: u64,
    last_bulk_us: u64, // when our bulk last moved on this link
    // forward one-way delay (receiver clock - our clock: offset unknown but
    // fixed): 10 s windowed minimum; current run of samples above it
    min_owd: i64,
    min_owd_stamp: u64,
    owd_high_since: u64,
    owd_high_n: u32,
    // Startup's entry level: its first one-way delays (frames sent before
    // our own queue could build) and their least (i64::MIN until then)
    entry_owd: Vec<i64>,
    entry_ref: i64,
    // standing-queue ceiling (see DQ_MIN_US): this round's least one-way
    // delay and RTT, the 30 s least one-way delay, the ceiling (bytes,
    // INFINITY = none), the round it last triggered, whether this round
    // sent up against it
    round_min_owd: i64,
    round_min_rtt: u64,
    base_owd: i64,
    base_owd_stamp: u64,
    dq_cap: f64,
    dq_round: u64,
    dq_us: u64, // when the standing-queue ceiling last fired (0 = never)
    // what the round the ceiling fired in delivered and its queue (us): the
    // ceiling is tested against the rounds after it
    dq_test: Option<(f64, u64)>,
    pub dq_paths: u64, // ceilings found to be the path's delay
    pbw_round: u64, // the round ProbeBW began
    round_dq_limited: bool,
    // loss estimate from (tx_pkts, rx_pkts) anchors
    loss_mark: Option<(u64, u64)>,
    pub loss: f64,
    // samples taken into `loss`, and before the first: what was lost of
    // the frames since the mark
    loss_n: u32,
    loss_early: f64,
    pub last_bw_sample: f64,
}

impl Ctrl {
    pub fn new(mss: usize, seed: u64) -> Ctrl {
        Ctrl {
            mss: mss as f64,
            mode: Mode::Startup,
            srtt_us: 0,
            rttvar_us: 0,
            min_rtt_us: u64::MAX,
            min_rtt_stamp: 0,
            round_max: VecDeque::new(),
            cur_round_max: 0.0,
            seed: 0.0,
            seed_rounds: 0,
            last_real_bw: 0.0,
            last_real_us: 0,
            backlog_bw: (0.0, 0),
            best_bw: (0.0, 0),
            restart_ref: (0.0, 0),
            acked_sent: 0,
            restartups: 0,
            rx_hint: 0.0,
            lr: LossResp::default(),
            last_rx_ts: 0,
            round_rx0: (0, 0),
            round_loss: (0.0, 0),
            bw_lo: f64::INFINITY,
            lo_round: 0,
            lo_streak: 0,
            lo_last: (0.0, 0),
            lo_cut: (0.0, 0),
            lo_regrown: false,
            lo_slow_until: 0,
            lo_big: false,
            lo_episodes: VecDeque::new(),
            lo_test: None,
            line_hold: (0, 0.0),
            lo_undos: 0,
            restart_cap: 0.0,
            cap_over: 0,
            loss_hist: VecDeque::new(),
            lo_win: VecDeque::new(),
            round_start_us: 0,
            rounds: 0,
            full_bw: 0.0,
            full_bw_cnt: 0,
            cycle_idx: 0,
            cycle_stamp: 0,
            probe_extra_us: PROBE_QUEUE_US,
            probe_bw0: 0.0,
            rng: Rng::new(seed),
            tx_hist: VecDeque::new(),
            tx_bytes: 0,
            tx_pkts: 0,
            rx_hist: VecDeque::new(),
            rx_bytes: 0,
            rx_pkts: 0,
            app_limited_mark: 0,
            round_ok: false,
            round_limited: true,
            round_queued: false,
            round_lossy: false,
            bulk_bytes: 0,
            last_bulk_us: 0,
            round_bulk0: 0,
            min_owd: i64::MAX,
            min_owd_stamp: 0,
            owd_high_since: 0,
            owd_high_n: 0,
            entry_owd: Vec::new(),
            entry_ref: i64::MIN,
            round_min_owd: i64::MAX,
            round_min_rtt: u64::MAX,
            base_owd: i64::MAX,
            base_owd_stamp: 0,
            dq_cap: f64::INFINITY,
            dq_round: 0,
            dq_us: 0,
            dq_test: None,
            dq_paths: 0,
            pbw_round: 0,
            round_dq_limited: false,
            loss_mark: None,
            loss: 0.0,
            loss_n: 0,
            loss_early: 0.0,
            last_bw_sample: 0.0,
        }
    }

    pub fn min_rtt(&self) -> u64 {
        if self.min_rtt_us == u64::MAX {
            if self.srtt_us > 0 {
                self.srtt_us
            } else {
                INIT_RTT_US
            }
        } else {
            self.min_rtt_us
        }
    }

    pub fn srtt(&self) -> u64 {
        if self.srtt_us > 0 {
            self.srtt_us
        } else {
            self.min_rtt()
        }
    }

    fn bw_filtered(&self) -> f64 {
        let seed = if self.seed_rounds > 0 { self.seed } else { 0.0 };
        self.round_max.iter().copied().fold(self.cur_round_max.max(seed), f64::max)
    }

    /// Estimated bottleneck bandwidth, bytes/s.
    pub fn bw(&self) -> f64 {
        // before any sample: ten packets per RTT
        let init = 10.0 * self.mss * 1e6 / self.min_rtt() as f64;
        let mut m = self.bw_filtered();
        // ... and no less in Startup (a restart's seed has the same floor):
        // a fresh session's first samples come from windows that were mostly
        // idle (probes only), so without a floor Startup would double from
        // near zero and take seconds to ramp up.
        if self.mode == Mode::Startup && self.lr.start_floor {
            m = m.max(init);
        }
        m = m.min(self.bw_lo);
        if m > 0.0 { m } else { init }
    }

    /// The loss-response ceiling in force, bytes/s (0 = none).
    pub fn lo_cap(&self) -> f64 {
        if self.bw_lo.is_finite() { self.bw_lo } else { 0.0 }
    }

    pub fn bdp(&self) -> f64 {
        self.bw() * self.min_rtt() as f64 / 1e6
    }

    pub fn pacing_gain(&self) -> f64 {
        match self.mode {
            Mode::Startup => STARTUP_GAIN,
            Mode::Drain => DRAIN_GAIN,
            Mode::ProbeBw => CYCLE[self.cycle_idx],
        }
    }

    /// Pacing rate, bytes/s.
    pub fn pacing_rate(&self) -> f64 {
        // under a loss ceiling Startup's 2x would pace straight past it (lab,
        // 60 Mbit policer: the ceiling held bw at 61 and Startup paced 122,
        // 38% lost); a probe's 1.25 over it is the most anything goes. The
        // rate is capped, not the gain: from a restart far below the ceiling
        // Startup still doubles (capping the gain made it crawl 12 -> 45 at
        // 1.25x a round while a 60 Mbit UDP flow lost ~7,000 frames)
        // in ProbeBW the path's own random loss is sent on top (spec §3: it
        // does not lower the rate; REPAIR / ARQ cover it): the estimate is
        // what arrived, so pacing at it sends only (1 - p) of what the path
        // carries. The path's own loss is the least of the last rounds' loss:
        // a policer's or an overshoot's disappears in the 0.75 drain phase.
        // ... and in Startup too once the path's own loss is known (a few
        // rounds): a link losing 30% doubled 1.4x a round without it, and a
        // restart from a low estimate crawled (unit test, 30% loss: 5 Mbps
        // over the 3 s after an idle where the link carries 28)
        let loss_cover = 1.0 / (1.0 - self.path_loss().min(MAX_COVER));
        let cover = match self.mode {
            Mode::ProbeBw if !self.lr.cover => loss_cover,
            Mode::ProbeBw | Mode::Startup => self.path_cover(),
            _ => 1.0,
        };
        let r = self.pacing_gain() * self.bw() * cover;
        let r = if self.bw_lo.is_finite() { r.min(CYCLE[0] * self.bw_lo * cover) } else { r };
        // a restart begins at half the old estimate: Startup doubling from
        // there paces twice the path it already knows (lab, 36 Mbit uplink
        // with a 50 ms buffer: restart at 33, paced 67, 30% lost, the
        // streams re-sent 900 records and dropped to 12 Mbps for a second)
        // ... and the path's own loss on top of it: its lift needs two
        // rounds delivering 10% over the old rate, which 1.25x of it on a
        // path losing 15% never does (lab busy line, a 60 Mbps download
        // after a 22 Mbps one held at 35 where the path carried 55)
        let r = if self.mode == Mode::Startup && self.restart_cap > 0.0 { r.min(CYCLE[0] * self.restart_cap * loss_cover) } else { r };
        r.max(16_000.0)
    }

    /// Inflight cap, bytes.
    /// 2 x BDP, with the path's own loss on top: inflight counts the frames
    /// it lost until they are given up, and the estimate is what arrived
    /// (lab, eth0 down losing 30%: cwnd held a restart from 3.1 Mbps to 8.6
    /// over 3.2 s, its inflight 221-470 KB against ~190)
    pub fn cwnd(&self) -> f64 {
        (2.0 * self.bdp() * self.path_cover()).min(self.dq_cap).max(16.0 * self.mss)
    }

    /// What pacing and cwnd add for the path's own random loss: 1 / (1 - p),
    /// p the least of the last rounds' loss, at most MAX_COVER; nothing
    /// before three rounds are known. A fresh link's first loss estimate
    /// widened cwnd on the 300 ms one of two links and a single upload's
    /// in-order stream waited for it (bench S6s: 12.6-14.2 Mbps in 3 of 5
    /// runs against 18-20)
    /// ... except in a fresh link's Startup, which takes the loss seen so
    /// far (the first 16 frames on; the first 256-frame sample took 2.5 s at
    /// 1 Mbps): a link losing 30% grew 1.3x a round and its first 3 s
    /// carried 1 Mbps (unit test fresh_start). Its rates are far below the
    /// path's then, so the loss is the path's; an overshoot's ends Startup.
    fn path_cover(&self) -> f64 {
        if !self.lr.cover {
            return 1.0;
        }
        let p = if self.loss_hist.len() >= 3 {
            self.path_loss()
        } else if self.mode == Mode::Startup && self.lr.start_cover {
            if self.loss_n == 0 { self.loss_early } else { self.path_loss() }
        } else {
            return 1.0;
        };
        1.0 / (1.0 - p.min(MAX_COVER))
    }

    /// Still in a Startup without a restart cap (a fresh session, or the
    /// restart after a trickle: the estimate is what little went before),
    /// the path shows no queue
    /// (smoothed RTT within an eighth of min_rtt, at least 10 ms, of it)
    /// and neither the loss nor the standing-queue ceiling holds the rate:
    /// what the tunnel's own pacing holds back, it holds back for nothing
    /// (engine FIFO_WAIT_US). Not in ProbeBW: there the estimate is the
    /// path's, the FIFO holds a loaded link's standing queue, and the smoothed
    /// RTT lags each dip of the TCPs' sawtooth - draining the FIFO into one
    /// filled the line's 300 ms buffer (bench S2c ping p95 400-575 ms). Not
    /// after a restart from the link's own backlogged rate: that paces from
    /// a real estimate, and the RTT before the idle hides a path that has
    /// since slowed (bench S2i, 40 -> 15 Mbps over the idle: ping p95 375)
    pub fn path_has_room(&self) -> bool {
        let min = self.min_rtt();
        self.mode == Mode::Startup && self.restart_cap <= 0.0 && self.srtt() <= min + (min / 8).max(10_000) && !self.bw_lo.is_finite() && !self.dq_cap.is_finite()
    }

    /// The standing-queue ceiling on inflight in force, bytes (0 = none).
    pub fn dq_cap(&self) -> f64 {
        if self.dq_cap.is_finite() { self.dq_cap } else { 0.0 }
    }

    fn note_dq_limited(&mut self, now: u64) {
        if self.dq_cap.is_finite() && self.inflight(now) >= 0.9 * self.dq_cap {
            self.round_dq_limited = true;
        }
    }

    fn rtt_guard(&self) -> u64 {
        self.srtt() + (4 * self.rttvar_us).max(20_000) + 10_000
    }

    fn tx_at(&self, t: u64) -> (u64, u64) {
        // last history point at or before t (history is time-ordered)
        match self.tx_hist.partition_point(|&(ts, _, _)| ts <= t) {
            0 => (0, 0),
            i => (self.tx_hist[i - 1].1, self.tx_hist[i - 1].2),
        }
    }

    /// Bytes sent but neither reported received nor presumed lost. Anything
    /// sent more than one guarded RTT ago that the receiver has not counted
    /// is treated as lost (FEC/ARQ own its recovery, not the cap).
    pub fn inflight(&self, now: u64) -> f64 {
        let (old_b, _) = self.tx_at(now.saturating_sub(self.rtt_guard()));
        // what was sent before the newest frame the peer acknowledged has
        // arrived or is lost (links are FIFO): a lost frame held its place
        // for rtt_guard (srtt + 4 rttvar + 10 ms) where a delivered one left
        // after srtt, and a link losing 30% sat at its cwnd growing 1.25x a
        // round, the end of Startup (lab, eth0 down losing 30%: a restart
        // from 0.5 Mbps out at 2.4, the round at 15 Mbps of 44)
        let acked_b = if self.lr.rack && self.acked_sent > 1000 { self.tx_at(self.acked_sent - 1000).0 } else { 0 };
        self.tx_bytes.saturating_sub(self.rx_bytes.max(old_b).max(acked_b)) as f64
    }

    /// The peer acknowledged a frame of this link sent at `sent`.
    pub fn on_acked_sent(&mut self, sent: u64) {
        self.acked_sent = self.acked_sent.max(sent);
    }

    /// A bulk frame sent by the pacer.
    pub fn on_send(&mut self, now: u64, bytes: usize) {
        let (b, p) = (self.tx_bytes + bytes as u64, self.tx_pkts + 1);
        self.sync_tx(now, b, p);
        self.note_bulk(now);
        self.bulk_bytes += bytes as u64;
        self.note_dq_limited(now);
    }

    /// Our bulk moves again. After a long idle the rate filter only holds
    /// what the link carried back then, which on a cellular or shared line
    /// says little minutes later: resuming at that maximum (or at twice it,
    /// in Startup) overruns a path that has slowed. Start again from an
    /// eighth of it in Startup, which finds the current rate in a few rounds
    /// without triggering RTO bursts (bench S2i).
    fn note_bulk(&mut self, now: u64) {
        // the seed comes from the last estimate built from real samples, never
        // from a previous seed: sparse bulk during a download (iperf3's
        // control messages, one every few seconds) restarted the link again
        // and again, an eighth each time (35 -> 4.4 -> 0.55 -> 0.39 Mbps),
        // causing the next upload to start near zero and overrun the ingress
        // queue.
        let real = self.round_max.iter().copied().fold(self.cur_round_max, f64::max);
        // ... nor from a trickle (under 64 frames a round trip): it says
        // nothing of the path, and after a restart (which clears the filter)
        // it would otherwise become the "real" estimate the next restart seeds
        // from. A trickle replaces an estimate only once that one is over a
        // minute old.
        let trickle = 64.0 * self.mss * 1e6 / self.min_rtt() as f64;
        if real > 0.0 && (real >= trickle || real >= self.last_real_bw || now > self.last_real_us + LO_MEMORY_US) {
            self.last_real_bw = real;
            if real >= trickle {
                self.last_real_us = now;
            }
        }
        // ... or from what the peer delivered to us on this link: during a
        // download our direction carries only ACKs, so its own estimate is
        // their rate, and the first upload of a session would otherwise crawl
        // up from ~0.4 Mbps for seconds (bench S2z).
        // Only our own estimate says what this direction carries; the peer's
        // delivery to us (rx_hint) is the other direction's, often faster, so
        // from it we restart at an eighth, uncapped. When we have our own
        // backlogged estimate within the last two minutes, use it as the base
        // even on asymmetric links where the reverse direction is much faster.
        // Backlogged rounds only: a direction carrying ACKs is never
        // backlogged, and using an ACK-rate estimate would cap the next
        // restart far too low (bench S6f, S10i).
        let backlog = self.backlog_bw.0 > 0.0 && now < self.backlog_bw.1 + 2 * LO_MEMORY_US;
        let own = self.last_real_bw >= 0.5 * self.rx_hint || backlog;
        let mut base = if self.last_real_bw >= 0.5 * self.rx_hint { self.last_real_bw } else if backlog { self.backlog_bw.0 } else { self.rx_hint };
        // a cut within the last minute says what the path really carried:
        // the max filter also holds a policer's line-rate bursts (lab, 60
        // Mbit policer: restart from half of 87 paced 174 into it, 16-39%
        // lost, the streams down to 6-24 Mbps for seconds)
        // ... once it is a pattern: two cut episodes within the memory. One
        // overshoot (or a lone loss spike) says nothing of the path's rate
        // (lab, a clean 70 Mbit downlink: a warm-up's single cut to 24 Mbps
        // capped the next minute's 60 Mbit UDP restart at ~33, 38% lost)
        let episodes = self.lo_episodes.iter().filter(|&&t| now < t + LO_MEMORY_US).count();
        let lo_recent = self.lo_last.0 > 0.0 && now < self.lo_last.1 + LO_MEMORY_US && episodes >= 2;
        if lo_recent {
            base = base.min(self.lo_last.0);
        }
        if self.last_bulk_us != 0 && now > self.last_bulk_us + IDLE_RESET_US && base > 0.0 {
            let share = if own { self.lr.restart } else { RESTART_HINTED };
            self.seed = (base * share).max(10.0 * self.mss * 1e6 / self.min_rtt() as f64);
            // the cap is for a direction that carried bulk before the idle:
            // under 64 frames a round trip the estimate came from a trickle
            // and says nothing of the path (capping at 1.25x a trickle would
            // hold Startup at the minimum floor).
            let bulk = base >= 64.0 * self.mss * 1e6 / self.min_rtt() as f64;
            // (the other direction's delivery counts here: research needs a
            // probe that found room, which a slower uplink never shows)
            // ... only while this direction has no bulk rate of its own: on an
            // asymmetric line, using the faster download rate as the upload's
            // research reference causes repeated overshoots and loss. An ACK
            // trickle's rate is none: bulk, as for the cap.
            self.restart_ref = (if own && bulk { base } else { base.max(self.rx_hint) }, now);
            self.seed_rounds = BW_ROUNDS - 1;
            self.restart_cap = if own && bulk { base } else { 0.0 };
            self.cap_over = 0;
            // and Startup stops near that level: a policer's bucket lets its
            // doubling through at line rate, the loss shows a round later
            // (lab: restart at 23-28 Mbps, Startup paced 165 into 60, 29-39%
            // lost). The ceiling goes or grows as after any cut.
            if lo_recent {
                self.bw_lo = self.lo_last.0 * 1.1;
                self.lo_round = self.rounds;
            }
            self.round_max.clear();
            self.lo_win.clear();
            self.lo_test = None;
            self.cur_round_max = 0.0;
            self.full_bw = 0.0;
            self.full_bw_cnt = 0;
            self.mode = Mode::Startup;
            self.probe_extra_us = PROBE_QUEUE_US;
            self.app_limited_mark = 0;
            self.owd_high_since = 0;
            self.owd_high_n = 0;
            self.entry_owd.clear();
            self.entry_ref = i64::MIN;
            // the ceiling followed the old rate; Startup's own queue rule
            // stops the restart
            self.dq_cap = f64::INFINITY;
        }
        self.last_bulk_us = now;
    }

    /// Cumulative frames/bytes sent on this link by anyone (bulk, DIRECT,
    /// ACK, probes): the receiver counts every frame, so the sender must too.
    pub fn sync_tx(&mut self, now: u64, tx_bytes: u64, tx_pkts: u64) {
        if tx_bytes == self.tx_bytes && tx_pkts == self.tx_pkts {
            return;
        }
        self.tx_bytes = tx_bytes;
        self.tx_pkts = tx_pkts;
        match self.tx_hist.back_mut() {
            Some(last) if now < last.0 + 1000 => {
                last.1 = self.tx_bytes;
                last.2 = self.tx_pkts;
            }
            _ => self.tx_hist.push_back((now, self.tx_bytes, self.tx_pkts)),
        }
        let keep_from = now.saturating_sub(8_000_000);
        while self.tx_hist.len() > 2 && self.tx_hist[1].0 < keep_from {
            self.tx_hist.pop_front();
        }
    }

    /// Cumulative bulk bytes the pacer itself sent on this link.
    pub fn sync_bulk(&mut self, now: u64, bytes: u64) {
        let more = bytes > self.bulk_bytes;
        if more {
            self.note_bulk(now);
        }
        self.bulk_bytes = bytes;
        if more {
            self.note_dq_limited(now);
        }
    }

    fn sent_bulk_this_round(&self) -> bool {
        self.bulk_bytes.saturating_sub(self.round_bulk0) as f64 >= 4.0 * self.mss
    }

    /// The sender found nothing to send while this link could have sent.
    pub fn set_app_limited(&mut self) {
        self.app_limited_mark = self.tx_bytes.max(1);
    }

    pub fn app_limited(&self) -> bool {
        self.app_limited_mark != 0
    }

    pub fn on_rtt(&mut self, now: u64, rtt: u64) {
        if rtt == 0 {
            return;
        }
        if self.srtt_us == 0 {
            self.srtt_us = rtt;
            self.rttvar_us = rtt / 2;
        } else {
            let d = self.srtt_us.abs_diff(rtt);
            self.rttvar_us = (3 * self.rttvar_us + d) / 4;
            self.srtt_us = (7 * self.srtt_us + rtt) / 8;
        }
        if rtt <= self.min_rtt_us || now > self.min_rtt_stamp + MIN_RTT_WIN_US {
            self.min_rtt_us = rtt;
            self.min_rtt_stamp = now;
        }
        self.round_min_rtt = self.round_min_rtt.min(rtt);
    }

    /// Forward one-way delay sample: when the receiver got a frame (its
    /// clock) minus when we sent it (ours).
    ///
    /// Startup ends as soon as every sample for a quarter min_rtt (>= 20 ms,
    /// >= 8 samples) sat an eighth of min_rtt (>= 5 ms) above the minimum:
    /// the pipe is full and Startup is building a queue. Waiting for three
    /// flat rounds filled the 300 ms bench queue and stalled TCP in RTO
    /// backoff; a whole-round test still let one BDP of queue build (bench S2c).
    /// One-way, not RTT: the other direction's Startup queue delays our ACKs,
    /// and an RTT rule would exit Startup prematurely.
    ///
    /// The minimum is no lower than Startup's entry level (see entry_level):
    /// a line whose own delay jitter sits above its 10 s minimum without any
    /// queue of ours would otherwise trip the exit rule prematurely.
    pub fn on_owd(&mut self, now: u64, owd: i64) {
        if owd <= self.min_owd || now > self.min_owd_stamp + MIN_RTT_WIN_US {
            self.min_owd = owd;
            self.min_owd_stamp = now;
        }
        if owd <= self.base_owd || now > self.base_owd_stamp + BASE_OWD_WIN_US {
            self.base_owd = owd;
            self.base_owd_stamp = now;
        }
        self.round_min_owd = self.round_min_owd.min(owd);
        let min_rtt = self.min_rtt();
        let floor = if self.mode == Mode::Startup { self.min_owd.max(self.entry_level(now, owd)) } else { self.min_owd };
        if owd - floor > (min_rtt / 8).max(5_000) as i64 {
            if self.owd_high_n == 0 {
                self.owd_high_since = now;
            }
            self.owd_high_n += 1;
            if self.mode == Mode::Startup
                && self.sent_bulk_this_round()
                && self.owd_high_n >= 8
                && now >= self.owd_high_since + (min_rtt / 4).max(20_000)
            {
                self.end_startup();
            }
        } else {
            self.owd_high_n = 0;
        }
    }

    /// Startup's entry level with `owd` taken in: the least one-way delay
    /// of its first four samples (i64::MIN before four). Not a quantile of
    /// its whole first round: a restart onto a path that got slower queues
    /// within that round, and the lower quartile took that queue in (bench
    /// S2i, 4 runs each: ping p95 300 x4 with the first four, 300-375 with
    /// the quartile, 300-325 with the 10th percentile).
    ///
    /// The entry level is also the path's own one-way delay now: those
    /// samples crossed an empty pipe. A base for the standing-queue ceiling
    /// below it is from before the path's baseline latency rose while idle,
    /// which would otherwise be mistaken for our own standing queue.
    fn entry_level(&mut self, now: u64, owd: i64) -> i64 {
        if self.entry_ref == i64::MIN {
            self.entry_owd.push(owd);
            if self.entry_owd.len() >= ENTRY_OWD_SAMPLES {
                self.entry_ref = self.entry_owd.iter().copied().min().unwrap();
                self.entry_owd = Vec::new();
                if self.entry_ref > self.base_owd {
                    self.base_owd = self.entry_ref;
                    self.base_owd_stamp = now;
                }
            }
        }
        self.entry_ref
    }

    /// Cumulative receiver counters for this link from an ACK.
    pub fn on_report(&mut self, now: u64, rx_ts: u64, rx_bytes: u64, rx_pkts: u64) {
        if rx_bytes < self.rx_bytes || rx_pkts < self.rx_pkts {
            return; // stale / reordered ACK
        }
        self.rx_bytes = rx_bytes;
        self.rx_pkts = rx_pkts;
        if self.rx_hist.back().map_or(true, |&(t, _)| rx_ts > t) {
            self.rx_hist.push_back((rx_ts, rx_bytes));
            self.last_rx_ts = rx_ts;
        }
        // bandwidth sample over ~one min_rtt of receiver time
        let win = self.min_rtt().max(20_000);
        while self.rx_hist.len() > 2 && self.rx_hist[1].0 + win <= rx_ts {
            self.rx_hist.pop_front();
        }
        if self.inflight(now) >= 1.5 * self.bdp() {
            self.round_queued = true;
        }
        let limited = self.app_limited_mark != 0;
        if limited && rx_bytes > self.app_limited_mark {
            self.app_limited_mark = 0; // deliveries passed the idle point
        }
        if let Some(&(t0, b0)) = self.rx_hist.front() {
            let span = rx_ts.saturating_sub(t0);
            if span >= win / 2 && span > 0 {
                let s = (rx_bytes - b0) as f64 * 1e6 / span as f64;
                self.last_bw_sample = s;
                if !limited || s > self.bw_filtered() {
                    self.cur_round_max = self.cur_round_max.max(s);
                    self.round_ok = true;
                    if !limited {
                        self.round_limited = false;
                    }
                }
            }
        }
        self.advance(now);
    }

    /// Loss anchor: the receiver had counted `rx_pkts` frames on this link
    /// when it got a frame that was our `tx_pkts`-th on the link. Links are
    /// FIFO, so everything sent before that frame should have arrived.
    pub fn on_loss_anchor(&mut self, tx_pkts: u64, rx_pkts: u64) {
        match self.loss_mark {
            None => self.loss_mark = Some((tx_pkts, rx_pkts)),
            Some((s0, r0)) => {
                if tx_pkts < s0 {
                    return;
                }
                let ds = tx_pkts - s0;
                if ds >= 256 {
                    let dr = rx_pkts.saturating_sub(r0) as f64;
                    let p = (1.0 - dr / ds as f64).clamp(0.0, 1.0);
                    if p >= 0.10 {
                        self.round_lossy = true;
                    }
                    self.round_loss.0 += p;
                    self.round_loss.1 += 1;
                    self.loss = if self.loss == 0.0 && p > 0.0 { p } else { 0.75 * self.loss + 0.25 * p };
                    self.loss_n += 1;
                    self.loss_mark = Some((tx_pkts, rx_pkts));
                } else if self.loss_n == 0 && ds >= 16 {
                    self.loss_early = 1.0 - rx_pkts.saturating_sub(r0) as f64 / ds as f64;
                }
            }
        }
    }

    fn advance(&mut self, now: u64) {
        if self.round_start_us == 0 {
            self.round_start_us = now;
            self.cycle_stamp = now;
        }
        // round boundary: one min_rtt (srtt inflates with the very queue
        // Startup is building, which would stretch its exit)
        if now >= self.round_start_us + self.min_rtt().max(20_000) {
            let round_us = now - self.round_start_us;
            self.round_start_us = now;
            self.rounds += 1;
            // a round that sent under three quarters of what its pacing allowed
            // (the application offered less; repair symbols and re-sends keep
            // the sender from reporting app-limited) cannot have lost to our
            // overshoot, and what it delivered is what was offered, not the
            // path: no cut from it (otherwise a low-rate flow over a bursty
            // loss path would lower the ceiling for subsequent high-rate flows).
            let under = (self.round_ok && self.round_limited)
                || (self.bulk_bytes.saturating_sub(self.round_bulk0) as f64) < 0.75 * self.pacing_rate() * round_us as f64 / 1e6;
            // a round tells us about the pipe if the sender had backlog, or
            // if the path itself was queueing (a tunnel forwarding TCP is
            // "app-limited" most of the time even when the link is full)
            // ... or dropping heavily (a policer is a full pipe with no queue:
            // bench S2p, Startup at 2x into 8 x 3 Mbps policers lost 39%)
            // ... and only if the round carried our own data: an idle link's
            // reports (probes, ACKs) sample nothing about it, and cross-traffic
            // loading the line makes it look queued and lossy (bench S2r).
            // ... and only if the sender pushed: a round that sent under 3/4
            // of its pacing (the application offered less) neither filled
            // the pipe nor lost to it, whatever the path's own loss. A
            // queue still counts: TCP through the tunnel fills it itself.
            let counted = self.sent_bulk_this_round() && (self.round_queued || (!under && ((self.round_ok && !self.round_limited) || self.round_lossy)));
            let sent_bulk = self.sent_bulk_this_round();
            self.round_bulk0 = self.bulk_bytes;
            // rounds without an admissible sample do not age the filter
            if self.round_ok {
                self.round_max.push_back(self.cur_round_max);
                while self.round_max.len() + (self.seed_rounds > 0) as usize > BW_ROUNDS - 1 {
                    if self.seed_rounds > 0 {
                        self.seed_rounds -= 1;
                    } else {
                        self.round_max.pop_front();
                    }
                }
            }
            // what the path carried while we had more to send than it took
            // (see note_bulk)
            if sent_bulk && self.round_ok && !self.round_limited && !under {
                let real = self.round_max.iter().copied().fold(0.0, f64::max);
                if real > 0.0 {
                    self.backlog_bw = (real, now);
                    if real >= self.best_bw.0 || now > self.best_bw.1 + BEST_MEMORY_US {
                        self.best_bw = (real, now);
                    }
                }
            }
            // a restart's cap holds Startup near the rate before the idle,
            // until the path delivers more than that: two rounds in a row
            // that carried 10% over it lift the cap and Startup doubles as
            // usual. One round is not enough: a policer's token bucket, full
            // after idle, lets the first round through at line rate.
            // a round the restart cap held below Startup's doubling could not
            // grow a quarter: it is no sign of a full pipe (test model, 1 s
            // of 8% loss right after a restart from 13 Mbps: the lift came a
            // round late, three capped rounds had ended Startup at 15 of 34)
            let held = self.mode == Mode::Startup && self.restart_cap > 0.0 && self.pacing_gain() * self.bw() > CYCLE[0] * self.restart_cap;
            if self.mode == Mode::Startup && self.restart_cap > 0.0 && self.round_ok {
                self.cap_over = if self.cur_round_max >= 1.1 * self.restart_cap { self.cap_over + 1 } else { 0 };
                if self.cap_over >= 2 {
                    self.restart_cap = 0.0;
                }
            }
            self.cur_round_max = 0.0;
            self.round_ok = false;
            self.round_limited = true;
            self.round_queued = false;
            self.round_lossy = false;
            let (ls, ln) = std::mem::take(&mut self.round_loss);
            // the path's own loss: the least any of the last rounds lost.
            // The loss response triggers on loss above it, so steady random
            // loss of any level never cuts the rate.
            let prior = self.loss_hist.iter().copied().fold(f64::INFINITY, f64::min);
            let prior = if prior.is_finite() { prior } else { 0.0 };
            let span = self.last_rx_ts.saturating_sub(self.round_rx0.1);
            let delivered = if span > 0 { self.rx_bytes.saturating_sub(self.round_rx0.0) as f64 * 1e6 / span as f64 } else { 0.0 };
            self.standing_queue(now, sent_bulk, delivered, if ln > 0 { ls / ln as f64 } else { 0.0 });
            if ln > 0 {
                let rl = ls / ln as f64;
                let floor = self.loss_hist.iter().copied().fold(rl, f64::min);
                let over = self.lr.excess > 0.0 && rl - prior >= self.lr.excess && sent_bulk && ln >= LO_SAMPLES && !under;
                self.lo_streak = if over { self.lo_streak + 1 } else { 0 };
                // a few points over the path's own, round after round: a
                // rate just above a policer's (whose bucket refills in every
                // 0.75 phase, so the floor stays at the path's own). Over
                // fewer frames random loss alone can average that far above
                // the floor; it must clear three standard deviations too
                if sent_bulk && ln >= LO_SAMPLES && !under {
                    self.lo_win.push_back((ls, ln, delivered));
                    while self.lo_win.len() > self.lr.avg_rounds as usize {
                        self.lo_win.pop_front();
                    }
                }
                let avg_over = self.lr.avg_excess > 0.0 && self.lo_win.len() >= self.lr.avg_rounds as usize && {
                    let (s, n) = self.lo_win.iter().fold((0.0, 0u32), |a, &(s, n, _)| (a.0 + s, a.1 + n));
                    let noise = 3.0 * (prior * (1.0 - prior) / (n as f64 * 256.0)).sqrt();
                    s / n as f64 - prior >= self.lr.avg_excess.max(noise)
                };
                // the cut under test: did the lower rate lose less?
                if let Some(t) = &mut self.lo_test {
                    if self.rounds > t.round && sent_bulk && ln >= LO_SAMPLES && !under {
                        t.ls += ls;
                        t.ln += ln;
                        t.n += 1;
                    }
                }
                if let Some(t) = self.lo_test.filter(|t| t.n >= LO_TEST_ROUNDS) {
                    self.lo_test = None;
                    let post = t.ls / t.ln as f64;
                    if post - t.prior >= self.lr.avg_excess.max(0.5 * (t.pre_loss - t.prior)) {
                        self.undo_cut(t, post);
                    }
                }
                let held = self.rounds < self.line_hold.0 && rl < self.line_hold.1 + self.lr.excess;
                if ((over && self.lo_streak >= self.lr.rounds) || avg_over) && !held {
                    let pre_loss = if avg_over {
                        let (s, n) = self.lo_win.iter().fold((0.0, 0u32), |a, &(s, n, _)| (a.0 + s, a.1 + n));
                        s / n as f64
                    } else {
                        rl
                    };
                    // to what this or the round before delivered: one paced
                    // at 0.75 (a probe's loss shows a round later) carried
                    // less than the path does; older rounds may predate a
                    // real drop
                    let delivered = self.lo_win.iter().rev().take(2).fold(delivered, |m, w| m.max(w.2));
                    self.lo_win.clear();
                    let base = self.bw_lo.min(self.bw_filtered());
                    let (prev_lo, prev_last) = (self.bw_lo, self.lo_last);
                    self.bw_lo = delivered.max((1.0 - self.lr.backoff) * base);
                    if self.lo_regrown && self.rounds <= self.lo_cut.1 + LO_POLICER_ROUNDS && self.bw_lo <= LO_POLICER_SHARE * self.lo_cut.0 {
                        self.lo_slow_until = self.last_bulk_us + LO_MEMORY_US;
                    }
                    self.lo_cut = (self.bw_lo, self.rounds);
                    self.lo_regrown = false;
                    // ... in ProbeBW, the path's own loss known (LO_HIST
                    // rounds): a session's first rounds on a link losing 30%
                    // took that loss for a burst (the floor not yet learnt),
                    // and regrown fast it held the download at 16-21 Mbps
                    // against 27-46 in 3 of 12 rounds (lab, two links, eth0
                    // down 30% lost)
                    self.lo_big = self.mode == Mode::ProbeBw && self.loss_hist.len() >= LO_HIST && prior <= LO_BIG_FLOOR && pre_loss - prior >= LO_BIG_LOSS;
                    let pushed = self.lo_episodes.is_empty() || self.rounds >= self.lo_round + 4;
                    if pushed {
                        self.lo_episodes.push_back(self.last_bulk_us);
                        while self.lo_episodes.len() > 8 {
                            self.lo_episodes.pop_front();
                        }
                    }
                    self.lo_round = self.rounds;
                    self.lo_last = (self.bw_lo, self.last_bulk_us);
                    let startup = self.mode == Mode::Startup;
                    if startup {
                        self.end_startup();
                    }
                    self.lo_test = (pre_loss <= LINE_LOSS_MAX).then_some(LoTest {
                        round: self.rounds,
                        prior,
                        pre_loss,
                        prev_lo,
                        prev_last,
                        pushed,
                        startup,
                        ls: 0.0,
                        ln: 0,
                        n: 0,
                    });
                } else if self.bw_lo.is_finite() && rl <= floor + LO_SLACK && delivered >= 0.8 * self.bw_lo {
                    let fast = self.lr.regrow_fast > 0.0 && self.lo_big && self.last_bulk_us >= self.lo_slow_until;
                    self.bw_lo *= 1.0 + if fast { self.lr.regrow_fast } else { self.lr.regrow };
                    self.lo_regrown = true;
                    // the path carried it: that is the level to remember
                    // (a cut right after an overshoot sits far below it)
                    self.lo_last = (self.bw_lo, self.last_bulk_us);
                    if self.bw_lo >= self.bw_filtered() {
                        self.bw_lo = f64::INFINITY;
                    }
                }
                if self.bw_lo.is_finite() && self.rounds >= self.lo_round + self.lr.release {
                    self.bw_lo = f64::INFINITY;
                }
                self.loss_hist.push_back(rl);
                if self.loss_hist.len() > LO_HIST {
                    self.loss_hist.pop_front();
                }
            }
            self.round_rx0 = (self.rx_bytes, self.last_rx_ts);
            if self.mode == Mode::Startup && counted {
                let bw = self.bw();
                if bw >= self.full_bw * 1.25 {
                    self.full_bw = bw;
                    self.full_bw_cnt = 0;
                } else if !held {
                    self.full_bw_cnt += 1;
                    if self.full_bw_cnt >= 3 {
                        self.end_startup();
                    }
                }
            }
        }
        match self.mode {
            Mode::Drain => {
                if self.inflight(now) <= self.bdp() {
                    self.enter_probe_bw(now);
                }
            }
            Mode::ProbeBw => {
                let phase = now.saturating_sub(self.cycle_stamp);
                let gain = CYCLE[self.cycle_idx];
                // inflight still counts frames lost but not yet given up on
                let live = self.inflight(now) * (1.0 - self.loss.min(0.5));
                let next = if gain < 1.0 {
                    // the drain phase lasts until the queue is gone (at most
                    // two min_rtt)
                    (phase >= self.min_rtt() && live <= self.bdp()) || phase >= 2 * self.min_rtt()
                } else if gain > 1.0 {
                    // a probe pushes probe_extra_us of extra data: on a long
                    // full path a whole min_rtt at 1.25 queued 75 ms (300 ms
                    // RTT; ping p95 +75 against the +50 gate). Timed, not
                    // inflight-based: inflight counts the lost frames too.
                    // (Random loss no longer stretches it: pacing covers the
                    // path's own loss, the probe delivers its 1.25.)
                    phase >= self.min_rtt() || phase as f64 >= self.probe_extra_us / (gain - 1.0)
                } else {
                    phase >= self.min_rtt()
                };
                if next {
                    self.cycle_idx = (self.cycle_idx + 1) % CYCLE.len();
                    self.cycle_stamp = now;
                    if CYCLE[self.cycle_idx] > 1.0 {
                        self.begin_probe(now);
                    } else if self.cycle_idx == 2 {
                        // the probe and its drain are over and their samples
                        // in: far under the reference with room found, go
                        // back to Startup now, not a cycle (~2 s) later
                        let best = self.research_ref(now);
                        if best > 0.0 && self.bw_filtered() < RESEARCH_SHARE * best && self.probe_found_room() {
                            self.research(best);
                        }
                    }
                }
            }
            Mode::Startup => {}
        }
    }

    /// Round boundary: the standing-queue ceiling (see DQ_MIN_US).
    fn standing_queue(&mut self, now: u64, sent_bulk: bool, delivered: f64, round_loss: f64) {
        let owd = std::mem::replace(&mut self.round_min_owd, i64::MAX);
        let rtt = std::mem::replace(&mut self.round_min_rtt, u64::MAX);
        let limited = std::mem::take(&mut self.round_dq_limited);
        if owd == i64::MAX || rtt == u64::MAX || !sent_bulk || delivered <= 0.0 {
            return;
        }
        let q = (owd - self.base_owd).max(0) as u64;
        let thr = (self.min_rtt() / 2).max(DQ_MIN_US);
        // the pipe without our queue: RTT less the forward queue (a queue on
        // the way back delays the ACKs, the pipe needs that much more inflight)
        let pipe = rtt.saturating_sub(q).max(1_000);
        // (what was sent to deliver that: the round's loss on top, or the
        // path's own if more. Not the path's alone: it is the least of the
        // last 10 rounds and lags a line that starts losing - at 8% the
        // ceiling would otherwise follow delivery down round by round on a
        // newly lossy congested link).
        let lost = self.path_loss().max(round_loss).min(MAX_COVER);
        let fit = delivered / (1.0 - lost) * (pipe + thr / 2) as f64 / 1e6;
        // not in ProbeBW's first two rounds: the queue then is Startup's,
        // which Drain is taking down, and the round Drain ended in delivered
        // little.
        // A queue of ours shrinks when the ceiling takes inflight away and
        // what the line delivers holds; a path whose propagation delay grew
        // keeps its delay and delivers less: not our queue, so lift the
        // ceiling and update base_owd to the new baseline.
        if let Some((d0, q0)) = self.dq_test {
            // (a round the ceiling held: one whose TCPs sent less on their own
            // says nothing of the path)
            if self.dq_cap.is_finite() && limited && self.rounds > self.dq_round && 4 * q >= 3 * q0 && delivered <= 0.85 * d0 {
                self.dq_cap = f64::INFINITY;
                self.dq_test = None;
                self.base_owd = owd;
                self.base_owd_stamp = now;
                self.dq_paths += 1;
                return;
            }
            if q < q0 / 2 || !self.dq_cap.is_finite() {
                self.dq_test = None;
            }
        }
        if self.mode == Mode::ProbeBw && q > thr && self.rounds >= self.pbw_round + 2 {
            if self.dq_test.is_none() {
                self.dq_test = Some((delivered, q));
            }
            self.dq_cap = fit;
            self.dq_round = self.rounds;
            self.dq_us = self.last_bulk_us.max(1);
        } else if self.dq_cap.is_finite() {
            if self.rounds >= self.dq_round + self.lr.release {
                self.dq_cap = f64::INFINITY;
            } else if limited && q < thr / 4 {
                // held at the ceiling and the queue is gone: the link got faster
                self.dq_cap = (2.0 * self.dq_cap).max(fit);
            } else if limited || q > thr / 2 {
                // at most halved a round: one round that delivered little
                // (holes given up at once) took it to 53 KB on a 20 Mbit
                // line, and the rounds after it delivered 1-4 Mbps
                self.dq_cap = fit.max(self.dq_cap / 2.0);
            }
        }
    }

    /// Startup is over: the idle-restart seed only speeds it up, from here
    /// on what the path delivers rules (bench S2i: a seed at half the old
    /// estimate, held for 9 more rounds, paced 20 Mbps into a path that had
    /// dropped to 15 and kept ping 590 ms over the steady window)
    fn end_startup(&mut self) {
        self.mode = Mode::Drain;
        self.seed_rounds = 0;
        self.restart_cap = 0.0;
    }

    /// The lower rate lost as much: the loss was the path's (LO_TEST_ROUNDS).
    fn undo_cut(&mut self, t: LoTest, post: f64) {
        self.bw_lo = t.prev_lo;
        self.lo_last = t.prev_last;
        if t.pushed {
            self.lo_episodes.pop_back();
        }
        self.line_hold = (self.rounds + LINE_HOLD_ROUNDS, t.pre_loss.max(post));
        if t.startup && self.mode != Mode::Startup {
            self.mode = Mode::Startup;
            self.full_bw = 0.0;
            self.full_bw_cnt = 0;
        }
        self.lo_undos += 1;
    }

    fn enter_probe_bw(&mut self, now: u64) {
        self.mode = Mode::ProbeBw;
        self.pbw_round = self.rounds;
        // random start phase, never the drain phase; the probe at once when
        // Startup ended far under what research would aim back to
        let mut i = self.rng.next_below(CYCLE.len() as u64 - 1) as usize;
        if i >= 1 {
            i += 1;
        }
        let best = self.research_ref(now);
        if best > 0.0 && self.bw_filtered() < RESEARCH_SHARE * best {
            i = 0;
            self.probe_bw0 = 0.0;
        }
        self.cycle_idx = i;
        self.cycle_stamp = now;
        if CYCLE[i] > 1.0 {
            self.begin_probe(now);
        }
    }

    /// The loss FEC sizes REPAIR for: the estimate, and before its first
    /// sample (256 frames: a fresh session's first second of a slow-start
    /// TCP) what the frames so far lost, at least the prior (cfg loss_prior_pm).
    /// With 0, initial losses all fall back to ARQ and stall inner slow start.
    pub fn fec_loss(&self, prior: f64) -> f64 {
        if self.loss_n == 0 { self.loss_early.max(prior).min(MAX_COVER) } else { self.loss }
    }

    /// The path's own loss: the least of the last rounds'.
    fn path_loss(&self) -> f64 {
        let p = self.loss_hist.iter().copied().fold(f64::INFINITY, f64::min);
        if p.is_finite() { p } else { self.loss }
    }

    /// Loss without our own overshoot: the path's own, or the current
    /// estimate once that has decayed below it.
    pub fn own_loss(&self) -> f64 {
        self.path_loss().min(self.loss)
    }

    /// Size this probe from what the last one found: a probe that raised
    /// the estimate by at least half of what it could have says the path
    /// has headroom, so the next one may push twice as much (10 -> 40 Mbps
    /// at 300 ms RTT: 39 s to 80% with a fixed 20 ms budget). Compared on
    /// the max filter: a loss ceiling lifting is no headroom found (it
    /// doubled the probes into a policer).
    /// What research aims back to: the best backlogged estimate of the last
    /// minutes or, before there is one, what the last idle restart started
    /// from. 0 = none, or not now: a loss ceiling binds, or the link's rate
    /// swings (the standing-queue ceiling fired within SWING_MEMORY_US: a
    /// deep-buffered modem's fast second looks like room, and Startup into
    /// its slow phase would build a large queue).
    fn research_ref(&self, now: u64) -> f64 {
        let best = if now < self.best_bw.1 + BEST_MEMORY_US { self.best_bw.0 } else { 0.0 };
        let best = if now < self.restart_ref.1 + RESTART_REF_US { best.max(self.restart_ref.0) } else { best };
        let swings = self.dq_us > 0 && now < self.dq_us + SWING_MEMORY_US;
        if self.bw_lo.is_finite() || swings { 0.0 } else { best }
    }

    /// The last probe raised the estimate by at least half of what it could
    /// have: the path has room.
    fn probe_found_room(&self) -> bool {
        let could = self.probe_extra_us / self.min_rtt() as f64;
        self.probe_bw0 > 0.0 && self.bw_filtered() >= self.probe_bw0 * (1.0 + (could / 2.0).max(0.03))
    }

    fn begin_probe(&mut self, now: u64) {
        let bw = self.bw_filtered();
        if self.probe_bw0 > 0.0 {
            if self.probe_found_room() {
                self.probe_extra_us *= 2.0;
                let best = self.research_ref(now);
                if best > 0.0 && bw < RESEARCH_SHARE * best {
                    self.research(best);
                    return;
                }
            } else {
                self.probe_extra_us = PROBE_QUEUE_US;
            }
        }
        self.probe_bw0 = bw;
    }

    /// Startup again from the estimate, at most near `best` (RESEARCH_SHARE).
    fn research(&mut self, best: f64) {
        self.mode = Mode::Startup;
        self.full_bw = 0.0;
        self.full_bw_cnt = 0;
        self.restart_cap = best;
        self.cap_over = 0;
        self.owd_high_since = 0;
        self.owd_high_n = 0;
        self.entry_owd.clear();
        self.entry_ref = i64::MIN;
        self.probe_extra_us = PROBE_QUEUE_US;
        self.probe_bw0 = 0.0;
        self.restartups += 1;
    }

    pub fn mode_str(&self) -> &'static str {
        match self.mode {
            Mode::Startup => "startup",
            Mode::Drain => "drain",
            Mode::ProbeBw => "probe_bw",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Drive a controller against an ideal bottleneck of `cap` bytes/s and
    /// fixed RTT where the sender always has data (paces at the controller's
    /// rate, capped by cwnd; what exceeds `cap` waits in the bottleneck's
    /// queue, whose delay the RTT samples leave out).
    fn drive(c: &mut Ctrl, cap: f64, rtt: u64, until: u64, mut t: u64, rx_b: &mut f64) -> u64 {
        let step = 5_000u64;
        while t < until {
            let rate = c.pacing_rate();
            let allow = (c.cwnd() - c.inflight(t)).max(0.0);
            let send = (rate * step as f64 / 1e6).min(allow);
            if send > 0.0 {
                c.on_send(t, send as usize);
            }
            // deliveries: what was sent one rtt ago, at most cap
            let (b_then, _) = c.tx_at(t.saturating_sub(rtt));
            let can = *rx_b + cap * step as f64 / 1e6;
            *rx_b = (b_then as f64).min(can).max(*rx_b);
            c.on_rtt(t, rtt);
            c.on_report(t, t, *rx_b as u64, (*rx_b / 1400.0) as u64);
            t += step;
        }
        t
    }

    #[test]
    fn startup_finds_bandwidth_then_cycles() {
        let mut c = Ctrl::new(1400, 1);
        let cap = 5_000_000.0; // 40 Mbps
        let mut rx = 0.0;
        let t = drive(&mut c, cap, 300_000, 8_000_000, 1, &mut rx);
        assert_eq!(c.mode, Mode::ProbeBw, "mode {:?} bw {}", c.mode, c.bw());
        let bw = c.bw();
        assert!(bw > 0.85 * cap && bw < 1.3 * cap, "bw {bw}");
        // steady: delivered rate over the last 2 s near capacity
        let rx0 = rx;
        drive(&mut c, cap, 300_000, t + 2_000_000, t, &mut rx);
        let r = (rx - rx0) / 2.0;
        assert!(r > 0.8 * cap, "steady rate {r}");
    }

    #[test]
    fn startup_reaches_capacity_within_a_few_seconds() {
        let mut c = Ctrl::new(1400, 2);
        let cap = 5_000_000.0;
        let mut rx = 0.0;
        drive(&mut c, cap, 300_000, 4_000_000, 1, &mut rx);
        assert!(c.bw() > 0.8 * cap, "bw after 4s {}", c.bw());
    }

    #[test]
    fn long_idle_restarts_the_estimate() {
        // 40 Mbps until ProbeBW, 20 s of nothing, then the path carries 15 Mbps
        let mut c = Ctrl::new(1400, 7);
        let mut rx = 0.0;
        let t = drive(&mut c, 5_000_000.0, 300_000, 8_000_000, 1, &mut rx);
        assert_eq!(c.mode, Mode::ProbeBw);
        let old = c.bw();
        let t = t + 20_000_000;
        c.on_send(t, 1400);
        assert_eq!(c.mode, Mode::Startup, "no restart after a long idle");
        assert!(c.bw() <= old * c.lr.restart * 1.05, "kept the stale estimate: {} of {old}", c.bw());
        let mut rx = rx + 1400.0;
        drive(&mut c, 1_875_000.0, 300_000, t + 4_000_000, t, &mut rx);
        let bw = c.bw();
        assert!(bw > 0.8 * 1_875_000.0 && bw < 1.3 * 1_875_000.0, "bw 4 s after the idle {bw}");
    }

    #[test]
    fn sparse_bulk_does_not_compound_the_restart() {
        // 40 Mbps, then three lone bulk frames 6 s apart (no reports): each
        // restarts the link, but every seed is the restart share of the real estimate
        let mut c = Ctrl::new(1400, 9);
        let mut rx = 0.0;
        let t = drive(&mut c, 5_000_000.0, 300_000, 8_000_000, 1, &mut rx);
        let old = c.bw();
        for k in 1..=3u64 {
            c.on_send(t + k * 6_000_000, 1400);
        }
        let bw = c.bw();
        let r = c.lr.restart;
        assert!(bw > old * r * 0.95 && bw < old * r * 1.05, "seed {bw} after three restarts, real estimate {old}");
    }

    #[test]
    fn restart_on_an_asymmetric_link_starts_from_its_own_rate() {
        // a 36 Mbit uplink after a 64 Mbit download on the same link (lab,
        // shallow uplink: the restart took the download's rate as its base,
        // paced 67 into 36, a third lost in a round, 26 Mbps after)
        let mut c = Ctrl::new(1400, 10);
        let mut rx = 0.0;
        let t = drive(&mut c, 4_500_000.0, 300_000, 8_000_000, 1, &mut rx);
        let own = c.bw();
        c.rx_hint = 8_000_000.0;
        c.on_send(t + 6_000_000, 1400);
        assert_eq!(c.mode, Mode::Startup);
        assert!(c.pacing_rate() <= 1.3 * own, "restart paces {:.1} Mbps, own estimate {:.1}", c.pacing_rate() * 8e-6, own * 8e-6);
    }

    #[test]
    fn a_trickle_before_the_idle_does_not_cap_the_restart() {
        // the direction carried only a trickle (a few small HTTPS answers)
        // before the idle, then a download on a 60 Mbit path: the restart must
        // not cap Startup at 1.25x the trickle rate.
        let mut c = Ctrl::new(1400, 21);
        let mut rx = 0.0;
        let mut t = 1;
        for _ in 0..20 {
            c.set_app_limited();
            t = drive(&mut c, 12_500.0, 285_000, t + 500_000, t, &mut rx);
        }
        let t = t + 6_000_000;
        c.on_send(t, 1400);
        assert_eq!(c.mode, Mode::Startup);
        let mut rx = rx + 1400.0;
        drive(&mut c, 7_500_000.0, 285_000, t + 3_000_000, t, &mut rx);
        assert!(c.bw() > 0.5 * 7_500_000.0, "3 s after the restart: {:.2} Mbps of 60", c.bw() * 8e-6);
    }

    #[test]
    fn a_restart_capped_low_finds_a_faster_path() {
        // the estimate before the idle was 34 Mbps (shared link), the path now
        // carries 60 and the app offers 60: Startup must lift the restart cap
        // and reach 60 promptly.
        let mut c = Ctrl::new(1400, 18);
        let mut rx = 0.0;
        let t = drive(&mut c, 4_250_000.0, 300_000, 8_000_000, 1, &mut rx);
        assert!(c.bw() < 4_700_000.0);
        let t = t + 6_000_000;
        c.on_send(t, 1400);
        assert_eq!(c.mode, Mode::Startup);
        let mut rx = rx + 1400.0;
        drive(&mut c, 7_500_000.0, 300_000, t + 1_800_000, t, &mut rx);
        assert!(c.bw() > 0.9 * 7_500_000.0, "1.8 s after the restart: {:.1} Mbps of 60", c.bw() * 8e-6);
    }

    #[test]
    fn short_gaps_keep_the_estimate() {
        let mut c = Ctrl::new(1400, 8);
        let mut rx = 0.0;
        let t = drive(&mut c, 5_000_000.0, 300_000, 8_000_000, 1, &mut rx);
        let old = c.bw();
        c.on_send(t + 2_000_000, 1400);
        assert_eq!(c.mode, Mode::ProbeBw);
        assert_eq!(c.bw(), old);
    }

    #[test]
    fn probe_bw_finds_added_capacity() {
        // 10 Mbps until ProbeBW, then the path opens up to 40 Mbps
        let mut c = Ctrl::new(1400, 5);
        let mut rx = 0.0;
        let t = drive(&mut c, 1_250_000.0, 300_000, 8_000_000, 1, &mut rx);
        assert_eq!(c.mode, Mode::ProbeBw);
        let mut t = t;
        let t_open = t;
        while c.bw() < 0.8 * 5_000_000.0 && t < t_open + 60_000_000 {
            t = drive(&mut c, 5_000_000.0, 300_000, t + 100_000, t, &mut rx);
        }
        // full 1.25 probes: 14 s; a fixed 20 ms probe budget took 39 s
        assert!(t < t_open + 25_000_000, "80% of new capacity after {} s", (t - t_open) / 1_000_000);
    }

    #[test]
    fn startup_exits_on_forward_queue_not_on_ack_path_delay() {
        // 300 ms RTT; ACK-path queueing raises the RTT, forward queueing the OWD
        let run = |owd_rise: i64, rtt_rise: u64| {
            let mut c = Ctrl::new(1400, 6);
            let mut t = 1u64;
            for i in 0..400u64 {
                let late = i >= 200;
                c.on_send(t, 1400);
                c.on_rtt(t, 300_000 + if late { rtt_rise } else { 0 });
                c.on_owd(t, 150_000 + if late { owd_rise } else { 0 });
                t += 5_000;
            }
            c.mode
        };
        assert_eq!(run(0, 200_000), Mode::Startup, "ACK-path delay ended Startup");
        assert_eq!(run(60_000, 60_000), Mode::Drain, "forward queue did not end Startup");
    }

    #[test]
    fn loss_estimate_tracks_drop_rate() {
        let mut c = Ctrl::new(1400, 3);
        let mut t = 1u64;
        let mut rx_p = 0u64;
        for i in 0..20_000u64 {
            c.on_send(t, 1400);
            if i % 100 != 0 {
                rx_p += 1; // 1% loss
            }
            c.on_rtt(t, 50_000);
            c.on_report(t, t, rx_p * 1400, rx_p);
            c.on_loss_anchor(c.tx_pkts, rx_p);
            t += 500;
        }
        assert!((0.005..0.03).contains(&c.loss), "loss {}", c.loss);
    }

    /// A line of `line` bytes/s behind a token-bucket policer (`police`
    /// bytes/s, `bucket` bytes): frames over the bucket are dropped, the rest
    /// arrive after `rtt` plus their wait in the line's FIFO, but for a
    /// random share `p`.
    struct Policed {
        line: f64,
        police: f64,
        bucket: f64,
        rtt: u64,
        p: f64,
        rng: Rng,
        q: VecDeque<(u64, u64, u64, bool)>, // (arrives, sent, tx index, passed)
        last_dep: f64,
        tokens: f64,
        tok_t: f64,
        carry: f64,
        rx_b: u64,
        rx_p: u64,
        tx_p: u64,
        lost: u64,
        owd: bool, // feed one-way delays too (the receiver's clock is ours)
        offer: f64, // what the application offers, bytes/s (the sender sends no more)
        // forward delay jitter: a random walk in [0, jit] us, +-5 ms every
        // 100 ms with a jump 1 in 40 (frames stay in order)
        jit: u64,
        jit_now: u64,
        jit_t: u64,
        last_arr: u64,
        spike: u64, // extra forward delay now (us; frames stay in order)
    }

    impl Policed {
        fn new(line: f64, police: f64, bucket: f64, rtt: u64, p: f64) -> Policed {
            Policed { line, police, bucket, rtt, p, rng: Rng::new(99), q: VecDeque::new(), last_dep: 0.0, tokens: bucket, tok_t: 0.0, carry: 0.0, rx_b: 0, rx_p: 0, tx_p: 0, lost: 0, owd: false, offer: f64::INFINITY, jit: 0, jit_now: 0, jit_t: 0, last_arr: 0, spike: 0 }
        }

        fn drive(&mut self, c: &mut Ctrl, mut t: u64, until: u64) -> u64 {
            let step = 1_000u64;
            while t < until {
                if self.jit > 0 && t >= self.jit_t + 100_000 {
                    self.jit_t = t;
                    let r = self.rng.next_below(1 << 16);
                    self.jit_now = if r % 40 == 0 {
                        r * self.jit / (1 << 16)
                    } else {
                        (self.jit_now as i64 + (r % 11) as i64 * 1_000 - 5_000).clamp(0, self.jit as i64) as u64
                    };
                }
                let allow = (c.cwnd() - c.inflight(t)).max(0.0);
                self.carry += (c.pacing_rate().min(self.offer) * step as f64 / 1e6).min(allow);
                while self.carry >= 1400.0 {
                    self.carry -= 1400.0;
                    c.on_send(t, 1400);
                    self.tx_p += 1;
                    let dep = self.last_dep.max(t as f64) + 1400.0 * 1e6 / self.line;
                    self.last_dep = dep;
                    self.tokens = (self.tokens + self.police * (dep - self.tok_t) / 1e6).min(self.bucket);
                    self.tok_t = dep;
                    let mut ok = self.tokens >= 1400.0;
                    if ok {
                        self.tokens -= 1400.0;
                    } else {
                        self.lost += 1;
                    }
                    ok &= self.rng.next_f64() >= self.p;
                    let arr = (dep as u64 + self.rtt + self.jit_now + self.spike).max(self.last_arr);
                    self.last_arr = arr;
                    self.q.push_back((arr, t, self.tx_p, ok));
                }
                let mut got = None;
                while self.q.front().map_or(false, |f| f.0 <= t) {
                    let (_, sent, idx, ok) = self.q.pop_front().unwrap();
                    if ok {
                        self.rx_b += 1400;
                        self.rx_p += 1;
                        c.on_loss_anchor(idx, self.rx_p);
                        c.on_acked_sent(sent);
                        got = Some(t - sent);
                        if self.owd {
                            c.on_owd(t, (t - sent - self.rtt / 2) as i64);
                        }
                    }
                }
                if let Some(rtt) = got {
                    c.on_rtt(t, rtt);
                    c.on_report(t, t, self.rx_b, self.rx_p);
                }
                t += step;
            }
            t
        }
    }

    #[test]
    fn startup_on_a_jittery_line_reaches_the_line_rate() {
        // 34 Mbit, 290 ms line with forward delay walking over 0-60 ms:
        // 2 Mbps for 10 s, 6 s idle, then full offer for 4 s across 24 walks.
        // Natural delay jitter must not prematurely exit Startup.
        let mut got = Vec::new();
        for seed in 1u64..=24 {
            let mut c = Ctrl::new(1400, 30);
            let mut p = Policed::new(4_250_000.0, 1e12, 1e12, 290_000, 0.0);
            p.owd = true;
            p.jit = 60_000;
            p.rng = Rng::new(seed);
            p.offer = 250_000.0;
            let t = p.drive(&mut c, 1, 10_000_000);
            p.offer = 0.0;
            let t = p.drive(&mut c, t, t + 6_000_000);
            p.offer = f64::INFINITY;
            let t = p.drive(&mut c, t, t + 2_000_000);
            let b0 = p.rx_b;
            p.drive(&mut c, t, t + 2_000_000);
            got.push((p.rx_b - b0) as f64 * 8.0 / 2e6);
        }
        let mut v = got.clone();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let low = got.iter().filter(|&&m| m < 0.7 * 34.0).count();
        assert!(v[12] >= 0.8 * 34.0 && low <= 3, "Mbps over seconds 2-4 on a 34 Mbit line: median {:.1}, {low} of 24 under 0.7 of it ({got:.1?})", v[12]);
    }

    #[test]
    fn a_restart_on_a_jittery_line_reaches_the_line_rate() {
        // Guard: an idle restart on a 40 Mbit, 250 ms line whose forward delay
        // walks over 0-120 ms reaches line rate within 2 s warm-up, measured
        // over the next 5 s across 24 walks.
        let mut got = Vec::new();
        for seed in 1u64..=24 {
            let mut c = Ctrl::new(1400, 40);
            let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 250_000, 0.0);
            p.owd = true;
            p.jit = 120_000;
            p.rng = Rng::new(seed);
            let t = p.drive(&mut c, 1, 6_000_000);
            p.offer = 0.0;
            let t = p.drive(&mut c, t, t + 20_000_000);
            p.offer = f64::INFINITY;
            let t = p.drive(&mut c, t, t + 2_000_000);
            let b0 = p.rx_b;
            p.drive(&mut c, t, t + 5_000_000);
            got.push((p.rx_b - b0) as f64 * 8.0 / 5e6);
        }
        let mut v = got.clone();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let low = got.iter().filter(|&&m| m < 0.8 * 40.0).count();
        assert!(v[12] >= 0.9 * 40.0 && low <= 2, "Mbps over seconds 2-7 of a restart on a 40 Mbit line: median {:.1}, {low} of 24 under 0.8 of it ({got:.1?})", v[12]);
    }

    #[test]
    fn startup_through_a_loss_burst_reaches_the_line_rate() {
        // 34 Mbit, 290 ms line, clean except for an 8% loss burst over 1 s
        // right as the upload starts (after 13 Mbps for 10 s and 6 s idle):
        // the burst must not be mistaken for a policer ceiling.
        for seed in [3u64, 5, 8, 13] {
            let mut c = Ctrl::new(1400, 31);
            let mut p = Policed::new(4_250_000.0, 1e12, 1e12, 290_000, 0.0);
            p.owd = true;
            p.rng = Rng::new(seed);
            p.offer = 1_650_000.0;
            let t = p.drive(&mut c, 1, 10_000_000);
            p.offer = 0.0;
            let t = p.drive(&mut c, t, t + 6_000_000);
            p.offer = f64::INFINITY;
            let mut t = t;
            for k in 0..20u64 {
                p.p = if (3..13).contains(&k) { 0.08 } else { 0.0 };
                t = p.drive(&mut c, t, t + 100_000);
            }
            let b0 = p.rx_b;
            p.drive(&mut c, t, t + 2_000_000);
            let mbps = (p.rx_b - b0) as f64 * 8.0 / 2e6;
            assert!(mbps >= 0.8 * 34.0, "seed {seed}: {mbps:.1} Mbps over seconds 2-4 on a 34 Mbit line ({:?}, lo {:.1})", c.mode, c.lo_cap() * 8e-6);
        }
    }

    #[test]
    fn a_loss_burst_while_startup_doubles_does_not_end_it() {
        // Fresh session on a 34 Mbit, 290 ms line encountering an 8% loss
        // burst for 1 s starting at 0.9 s while Startup is doubling.
        for seed in [3u64, 5, 8, 13] {
            let mut c = Ctrl::new(1400, 32);
            let mut p = Policed::new(4_250_000.0, 1e12, 1e12, 290_000, 0.0);
            p.owd = true;
            p.rng = Rng::new(seed);
            let mut t = 1;
            for k in 0..40u64 {
                p.p = if (9..19).contains(&k) { 0.08 } else { 0.0 };
                t = p.drive(&mut c, t, t + 100_000);
            }
            let b0 = p.rx_b;
            p.drive(&mut c, t, t + 2_000_000);
            let mbps = (p.rx_b - b0) as f64 * 8.0 / 2e6;
            assert!(mbps >= 0.8 * 34.0, "seed {seed}: {mbps:.1} Mbps over seconds 4-6 on a 34 Mbit line ({:?})", c.mode);
        }
    }

    #[test]
    fn an_early_startup_exit_on_a_line_with_room_climbs_back_fast() {
        // 40 Mbit, 300 ms; 10 s up; 8 s congested at 20 Mbit; 60 s idle;
        // then upload at 40 Mbit with a transient +60 ms forward delay spike
        // over 0.3-0.7 s; counted over seconds 3-8.
        for seed in [3u64, 5, 8, 13] {
            let mut c = Ctrl::new(1400, 43 + seed);
            let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 300_000, 0.0);
            p.owd = true;
            p.rng = Rng::new(seed);
            let mut t = p.drive(&mut c, 1, 10_000_000);
            p.line = 2_500_000.0;
            t = p.drive(&mut c, t, t + 8_000_000);
            p.offer = 0.0;
            t = p.drive(&mut c, t, t + 60_000_000);
            p.line = 5_000_000.0;
            p.offer = f64::INFINITY;
            t = p.drive(&mut c, t, t + 300_000);
            p.spike = 60_000;
            t = p.drive(&mut c, t, t + 400_000);
            p.spike = 0;
            t = p.drive(&mut c, t, t + 2_300_000);
            let b0 = p.rx_b;
            p.drive(&mut c, t, t + 5_000_000);
            let mbps = (p.rx_b - b0) as f64 * 8.0 / 5e6;
            // ProbeBW alone would creep slowly; research recovers full rate promptly.
            assert!(mbps >= 0.9 * 40.0, "seed {seed}: {mbps:.1} Mbps over seconds 3-8 on a 40 Mbit line ({:?}, bw {:.1})", c.mode, c.bw() * 8e-6);
        }
    }

    #[test]
    fn a_first_upload_whose_startup_ended_early_climbs_back_fast() {
        // First upload after a download (uplink carried only ACKs): 40 Mbit,
        // 265 ms; 0.3 Mbps ACKs for 8 s while download runs at 40 Mbps, 6 s
        // idle, then upload with +60 ms forward delay over 0.3-0.7 s; counted
        // over seconds 2-7.
        for seed in [3u64, 5, 8, 13] {
            let mut c = Ctrl::new(1400, 53 + seed);
            let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 265_000, 0.0);
            p.owd = true;
            p.rng = Rng::new(seed);
            c.rx_hint = 5_000_000.0;
            p.offer = 40_000.0;
            let mut t = p.drive(&mut c, 1, 8_000_000);
            p.offer = 0.0;
            t = p.drive(&mut c, t, t + 6_000_000);
            p.offer = f64::INFINITY;
            t = p.drive(&mut c, t, t + 300_000);
            p.spike = 60_000;
            t = p.drive(&mut c, t, t + 400_000);
            p.spike = 0;
            t = p.drive(&mut c, t, t + 1_300_000);
            let b0 = p.rx_b;
            p.drive(&mut c, t, t + 5_000_000);
            let mbps = (p.rx_b - b0) as f64 * 8.0 / 5e6;
            assert!(mbps >= 0.8 * 40.0, "seed {seed}: {mbps:.1} Mbps over seconds 2-7 on a 40 Mbit line ({:?}, bw {:.1}, research {})", c.mode, c.bw() * 8e-6, c.restartups);
        }
    }

    #[test]
    fn research_stays_quiet_on_a_steady_or_lower_line() {
        // a steady 40 Mbit line, one losing 8% at random, and one that drops
        // to 25 Mbit for good: no probe finds room far below the best, so
        // Startup never starts again and no queue builds
        for (loss, after) in [(0.0, 5_000_000.0), (0.08, 5_000_000.0), (0.0, 3_125_000.0)] {
            let mut c = Ctrl::new(1400, 44);
            let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 300_000, loss);
            p.owd = true;
            let mut t = p.drive(&mut c, 1, 15_000_000);
            p.line = after;
            let mut worst = 0u64;
            for _ in 0..30 {
                t = p.drive(&mut c, t, t + 1_000_000);
                worst = worst.max(c.srtt());
            }
            assert_eq!(c.restartups, 0, "loss {loss}, line {:.0} Mbps after", after * 8e-6);
            if after == 5_000_000.0 {
                assert!(worst < 300_000 + 100_000, "loss {loss}: srtt reached {} ms", worst / 1000);
            }
        }
    }

    #[test]
    fn a_line_that_starts_losing_does_not_drag_the_standing_queue_ceiling_down() {
        // 40 Mbit, 300 ms, 10 s up, then path becomes congested (20 Mbit,
        // 8% loss, +55 ms one-way delay) without pause; counted over the 8 s
        // after the change. The standing-queue ceiling must not spiral down
        // on lossy delivery samples.
        for seed in [3u64, 5, 8, 13] {
            let mut c = Ctrl::new(1400, 60 + seed);
            let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 300_000, 0.0);
            p.owd = true;
            p.rng = Rng::new(seed);
            let mut t = p.drive(&mut c, 1, 10_000_000);
            p.line = 2_500_000.0;
            p.p = 0.08;
            p.spike = 55_000;
            let b0 = p.rx_b;
            p.drive(&mut c, t, t + 8_000_000);
            let mbps = (p.rx_b - b0) as f64 * 8.0 / 8e6;
            // the line carries 18.4 Mbps net of 8% loss
            assert!(mbps >= 14.0, "seed {seed}: {mbps:.1} Mbps on a 20 Mbit line losing 8% ({:?}, bw {:.1}, dq {:.0} KB)", c.mode, c.bw() * 8e-6, c.dq_cap() / 1024.0);
        }
    }

    #[test]
    fn a_path_that_got_longer_is_not_taken_for_our_queue() {
        // 40 Mbit, 250 ms, 10 s, then propagation delay rises by +140 ms one
        // way with capacity unchanged: the standing-queue ceiling must recognize
        // the new baseline rather than halving inflight repeatedly.
        for seed in [3u64, 5, 8, 13] {
            let mut c = Ctrl::new(1400, 70 + seed);
            let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 250_000, 0.0);
            p.owd = true;
            p.rng = Rng::new(seed);
            let t = p.drive(&mut c, 1, 10_000_000);
            p.spike = 140_000;
            let t = p.drive(&mut c, t, t + 1_000_000);
            let b0 = p.rx_b;
            p.drive(&mut c, t, t + 8_000_000);
            let mbps = (p.rx_b - b0) as f64 * 8.0 / 8e6;
            assert!(mbps >= 34.0, "seed {seed}: {mbps:.1} Mbps of 40 after the path got 140 ms longer ({:?}, bw {:.1}, dq {:.0} KB)", c.mode, c.bw() * 8e-6, c.dq_cap() / 1024.0);
        }
    }

    #[test]
    fn research_aims_at_this_direction_own_rate_once_it_has_one() {
        // Asymmetric line: an upload round at 30 Mbps, 60 s idle while the
        // download runs at 47 Mbps, then the next upload. Research must aim
        // at this direction's own bulk rate rather than the faster download.
        let mut c = Ctrl::new(1400, 81);
        let mut p = Policed::new(3_750_000.0, 1e12, 1e12, 282_000, 0.0);
        p.owd = true;
        c.rx_hint = 47e6 / 8.0;
        let t = p.drive(&mut c, 1, 10_000_000);
        p.offer = 0.0;
        let t = p.drive(&mut c, t, t + 60_000_000);
        p.offer = f64::INFINITY;
        let t = p.drive(&mut c, t, t + 50_000);
        let r = c.research_ref(t) * 8e-6;
        assert!(r > 0.0 && r <= 1.1 * 30.0, "research aims at {r:.1} Mbps after an upload at 30");
    }

    #[test]
    fn seconds_of_line_loss_do_not_ratchet_the_rate_down() {
        // 40 Mbit, 300 ms, backlogged; 10% random loss for 4 s from 10 s;
        // counted over the 4 s and 2 s after: path loss must not ratchet the
        // rate ceiling down round after round.
        for seed in [3u64, 5, 8, 13] {
            let mut c = Ctrl::new(1400, 50 + seed);
            let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 300_000, 0.0);
            p.owd = true;
            p.rng = Rng::new(seed);
            let t = p.drive(&mut c, 1, 10_000_000);
            p.p = 0.10;
            let b0 = p.rx_b;
            let t = p.drive(&mut c, t, t + 4_000_000);
            p.p = 0.0;
            p.drive(&mut c, t, t + 2_000_000);
            let mbps = (p.rx_b - b0) as f64 * 8.0 / 6e6;
            // the line delivers 36 for 4 s, then 40
            assert!(mbps >= 0.9 * (4.0 * 36.0 + 2.0 * 40.0) / 6.0, "seed {seed}: {mbps:.1} Mbps (undone {}, lo {:.1})", c.lo_undos, c.lo_cap() * 8e-6);
        }
    }

    #[test]
    fn a_trickle_during_a_download_does_not_shrink_the_next_restart() {
        // 36 Mbps upload followed by idle stretches punctuated by sparse
        // control frames (1-3 DATA frames/s during a download): trickle frames
        // must not overwrite the real estimate or shrink the next restart.
        let mut c = Ctrl::new(1400, 35);
        let mut p = Policed::new(4_500_000.0, 1e12, 1e12, 290_000, 0.0);
        p.owd = true;
        let mut t = p.drive(&mut c, 1, 10_000_000);
        let before = c.bw();
        assert!(before > 0.8 * 4_500_000.0, "estimate {:.1}", before * 8e-6);
        c.rx_hint = 54e6 / 8.0;
        for _ in 0..6 {
            // idle 4.5 s, then one frame (the restart threshold is 5 s since the last bulk)
            p.offer = 0.0;
            t = p.drive(&mut c, t, t + 5_500_000);
            p.offer = 1e12;
            t = p.drive(&mut c, t, t + 1_000);
            p.carry = 0.0;
        }
        p.offer = 0.0;
        t = p.drive(&mut c, t, t + 6_000_000);
        p.offer = f64::INFINITY;
        p.drive(&mut c, t, t + 20_000);
        assert!(c.pacing_rate() >= 0.4 * before, "the upload after the trickle restarts paced {:.1} Mbps (estimate before {:.1})", c.pacing_rate() * 8e-6, before * 8e-6);
    }

    #[test]
    fn an_upload_after_a_faster_download_restarts_from_its_own_estimate() {
        // Asymmetric line: 18 Mbit uplink for 10 s, then a 100 Mbps download
        // (rx_hint) with occasional frames, then upload resumes. The uplink
        // must restart from its own backlogged estimate.
        let mut c = Ctrl::new(1400, 36);
        let mut p = Policed::new(2_250_000.0, 1e12, 1e12, 290_000, 0.0);
        p.owd = true;
        let mut t = p.drive(&mut c, 1, 10_000_000);
        let before = c.bw();
        assert!(before > 0.8 * 2_250_000.0, "estimate {:.1}", before * 8e-6);
        c.rx_hint = 100e6 / 8.0;
        // simulate two prior loss-burst cut episodes within the memory window
        c.lo_episodes.push_back(t - 20_000_000);
        c.lo_episodes.push_back(t - 5_000_000);
        c.lo_last = (16.5e6 / 8.0, t - 5_000_000);
        for _ in 0..3 {
            p.offer = 0.0;
            t = p.drive(&mut c, t, t + 5_500_000);
            p.offer = 1e12;
            t = p.drive(&mut c, t, t + 1_000);
            p.carry = 0.0;
        }
        p.offer = 0.0;
        t = p.drive(&mut c, t, t + 6_000_000);
        p.line = 4_250_000.0;
        p.offer = f64::INFINITY;
        p.drive(&mut c, t, t + 20_000);
        assert!(c.pacing_rate() >= 0.4 * before, "the upload paced {:.1} Mbps (own estimate before {:.1})", c.pacing_rate() * 8e-6, before * 8e-6);
    }

    #[test]
    fn a_second_of_a_quarter_lost_does_not_hold_the_rate_down() {
        // 40 Mbit, 290 ms, 10 s up, then a 1 s burst of 25% loss, then clean
        // again; counted over the 5 s after the burst: fast regrowth recovers
        // rate promptly once the burst clears.
        for seed in [3u64, 5, 8, 13] {
            let mut c = Ctrl::new(1400, 80 + seed);
            let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 290_000, 0.0);
            p.owd = true;
            p.rng = Rng::new(seed);
            let mut t = p.drive(&mut c, 1, 10_000_000);
            p.p = 0.25;
            t = p.drive(&mut c, t, t + 1_000_000);
            p.p = 0.0;
            let b0 = p.rx_b;
            p.drive(&mut c, t, t + 5_000_000);
            let mbps = (p.rx_b - b0) as f64 * 8.0 / 5e6;
            assert!(mbps >= 0.85 * 40.0, "seed {seed}: {mbps:.1} Mbps over the 5 s after a second of 25% loss ({:?}, bw {:.1}, lo {:.1})", c.mode, c.bw() * 8e-6, c.lo_cap() * 8e-6);
        }
    }

    #[test]
    fn a_link_that_loses_a_third_on_its_own_starts_up_as_fast() {
        // lab, two links, eth0 down losing 30%: after an idle the link
        // restarted from 3.1 Mbps and Startup took 3.2 s to reach 8.6 - its
        // inflight counts the lost frames until they are given up, cwnd (2 x
        // what arrives x RTT) held it, and Startup paced without the path's
        // own loss on top. 40 Mbit, 290 ms, 30% random loss, 10 s at 6 Mbps
        // (the link's share beside a cleaner one), idle 6 s, then backlog:
        // the link carries 28. Without the cover: 3.3-3.5 then 4.0 Mbps; a
        // clean link takes 38% of its rate in the first 3 s
        for seed in [3u64, 5, 8, 13] {
            let mut c = Ctrl::new(1400, 40 + seed);
            let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 290_000, 0.30);
            p.owd = true;
            p.rng = Rng::new(seed);
            let offer = p.offer;
            p.offer = 750_000.0;
            let t = p.drive(&mut c, 1, 10_000_000);
            p.offer = 0.0;
            let t = p.drive(&mut c, t, t + 6_000_000);
            p.offer = offer;
            let b0 = p.rx_b;
            let t = p.drive(&mut c, t, t + 3_000_000);
            let b1 = p.rx_b;
            p.drive(&mut c, t, t + 3_000_000);
            let (m1, m2) = ((b1 - b0) as f64 * 8.0 / 3e6, (p.rx_b - b1) as f64 * 8.0 / 3e6);
            assert!(m1 >= 0.3 * 28.0 && m2 >= 0.85 * 28.0, "seed {seed}: {m1:.1} then {m2:.1} Mbps after an idle on a link losing 30% ({:?}, bw {:.1})", c.mode, c.bw() * 8e-6);
        }
    }

    #[test]
    #[ignore]
    fn restart_after_low_warmup_by_loss() {
        for p_ in [0.0, 0.05, 0.15, 0.30] {
            let mut row = String::new();
            for seed in [3u64, 5, 8, 13] {
                let mut c = Ctrl::new(1400, 40 + seed);
                let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 290_000, p_);
                p.owd = true;
                p.rng = Rng::new(seed);
                let offer = p.offer;
                p.offer = 750_000.0;
                let t = p.drive(&mut c, 1, 10_000_000);
                p.offer = 0.0;
                let t = p.drive(&mut c, t, t + 6_000_000);
                p.offer = offer;
                let b0 = p.rx_b;
                let t = p.drive(&mut c, t, t + 3_000_000);
                let b1 = p.rx_b;
                p.drive(&mut c, t, t + 3_000_000);
                row += &format!(" {:5.1}/{:5.1}", (b1 - b0) as f64 * 8.0 / 3e6, (p.rx_b - b1) as f64 * 8.0 / 3e6);
            }
            eprintln!("RL {:2.0}% lost (carries {:.1}): first 3 s / next 3 s:{row}", p_ * 100.0, 40.0 * (1.0 - p_));
        }
    }

    /// A fresh session: 5 s of a trickle (probes, a few handshake frames),
    /// then backlog on a 40 Mbit, 290 ms line losing `loss`; Mbps over the
    /// first 3 s and the 3 s after
    fn fresh_start(seed: u64, loss: f64, floor: bool, rack: bool) -> (f64, f64) {
        let mut c = Ctrl::new(1400, 40 + seed);
        c.lr.start_floor = floor;
        c.lr.start_cover = floor;
        c.lr.rack = rack;
        let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 290_000, loss);
        p.owd = true;
        p.rng = Rng::new(seed);
        let offer = p.offer;
        p.offer = 600.0;
        let t = p.drive(&mut c, 1, 5_000_000);
        p.offer = offer;
        let b0 = p.rx_b;
        let t = p.drive(&mut c, t, t + 3_000_000);
        let b1 = p.rx_b;
        p.drive(&mut c, t, t + 3_000_000);
        ((b1 - b0) as f64 * 8.0 / 3e6, (p.rx_b - b1) as f64 * 8.0 / 3e6)
    }

    #[test]
    fn a_fresh_session_does_not_start_from_its_idle_samples() {
        // Fresh session after an idle period: probe-only samples must not pin
        // Startup to near-zero; clean 40 Mbit line ramps quickly with the floor.
        for seed in [3u64, 5, 8, 13] {
            let (a, b) = fresh_start(seed, 0.0, true, true);
            assert!(a >= 4.0 && b >= 0.9 * 40.0, "seed {seed}: {a:.1} then {b:.1} Mbps");
        }
    }

    #[test]
    fn a_fresh_link_losing_a_third_starts_up_as_a_clean_one() {
        // lab, eth0 down losing 30%, a fresh session: the link grew 1.3x a
        // round until three 256-frame loss samples were in (6 s to 7 Mbps).
        // The line carries 28; without the fresh Startup's cover and floor
        // 0.1-0.8 then 0.2-12 Mbps
        for seed in [3u64, 5, 8, 13] {
            let (a, b) = fresh_start(seed, 0.30, true, true);
            assert!(a >= 2.5 && b >= 0.8 * 28.0, "seed {seed}: {a:.1} then {b:.1} Mbps");
        }
    }

    #[test]
    #[ignore]
    fn fresh_start_matrix() {
        for loss in [0.0, 0.05, 0.15, 0.30] {
            for (floor, rack) in [(false, false), (true, false), (false, true), (true, true)] {
                let mut row = String::new();
                for seed in [3u64, 5, 8, 13] {
                    let (a, b) = fresh_start(seed, loss, floor, rack);
                    row += &format!(" {a:5.1}/{b:5.1}");
                }
                eprintln!("FS loss {:2.0}% floor {} rack {}:{row}", loss * 100.0, floor as u8, rack as u8);
            }
        }
    }

    #[test]
    fn a_policer_is_found_once_the_ceiling_regrows_into_it() {
        // 100 Mbit line, 60 Mbit policer with a 1 MB bucket: the first cut
        // regrows fast, comes back near the same level and from then on the
        // ceiling regrows 4% a round
        let mut c = Ctrl::new(1400, 11);
        let mut p = Policed::new(12_500_000.0, 7_500_000.0, 1_000_000.0, 286_000, 0.0);
        let t = p.drive(&mut c, 1, 20_000_000);
        assert!(c.lo_slow_until > t, "policer not found: slow until {} at {t}", c.lo_slow_until);
        // and a line without one never is (bench-like: 40 Mbit, 2% random loss)
        let mut c = Ctrl::new(1400, 12);
        let mut p = Policed::new(5_000_000.0, 1e12, 1e12, 290_000, 0.02);
        p.drive(&mut c, 1, 20_000_000);
        assert_eq!(c.lo_slow_until, 0);
    }

    #[test]
    fn a_policer_costs_little_loss_once_found() {
        // 100 Mbit line, 60 Mbit policer with a 1 MB token bucket, 286 ms RTT:
        // once detected, steady loss stays low while delivery stays near 60 Mbit.
        let mut c = Ctrl::new(1400, 11);
        let mut p = Policed::new(12_500_000.0, 7_500_000.0, 1_000_000.0, 286_000, 0.0);
        let t = p.drive(&mut c, 1, 10_000_000);
        let (b0, s0, l0) = (p.rx_b, p.tx_p, p.lost);
        p.drive(&mut c, t, t + 20_000_000);
        let lost = (p.lost - l0) as f64 / (p.tx_p - s0) as f64;
        let rate = (p.rx_b - b0) as f64 / 20.0;
        assert!(lost < 0.05, "steady loss {:.1}%", lost * 100.0);
        assert!(rate > 0.9 * 7_500_000.0, "steady delivery {:.1} Mbps", rate * 8e-6);
    }

    #[test]
    fn a_link_whose_rate_swings_keeps_no_standing_queue() {
        // A deep-buffered swinging link (14 / 4 Mbps alternating every second,
        // 9 Mbps average): the standing-queue ceiling keeps RTT bounded instead
        // of letting the max filter build multi-second queues.
        let mut c = Ctrl::new(1400, 22);
        let mut p = Policed::new(1_750_000.0, 1e12, 1e12, 290_000, 0.0);
        p.owd = true;
        let mut t = 1;
        let mut worst = 0u64;
        for k in 0..30u64 {
            p.line = if k % 2 == 0 { 1_750_000.0 } else { 500_000.0 };
            t = p.drive(&mut c, t, t + 1_000_000);
            if k >= 15 {
                worst = worst.max(c.srtt());
            }
        }
        // Standing-queue ceiling keeps RTT bounded well below multi-second bloat.
        assert!(worst < 290_000 + 400_000, "RTT reached {} ms on a 290 ms path", worst / 1000);
        let mbps = p.rx_b as f64 * 8.0 / 30e6;
        assert!(mbps >= 4.0, "{:.1} Mbps: less than the slow phase carries", mbps);
    }

    #[test]
    fn random_loss_does_not_trigger_the_averaged_cut() {
        // 12% random loss on a plain 20 / 60 Mbit line (bench S2h, lab 12%):
        // the averaged trigger must cost next to nothing
        for line in [2_500_000.0, 7_500_000.0] {
            let run = |avg: f64| {
                let mut c = Ctrl::new(1400, 12);
                c.lr.avg_excess = avg;
                let mut p = Policed::new(line, 1e12, 1e12, 286_000, 0.12);
                let t = p.drive(&mut c, 1, 10_000_000);
                let b0 = p.rx_b;
                p.drive(&mut c, t, t + 30_000_000);
                (p.rx_b - b0) as f64 / 30.0
            };
            let (off, on) = (run(0.0), run(LossResp::default().avg_excess));
            assert!(on > 0.97 * off, "{} Mbit line: {:.1} Mbps with the averaged trigger, {:.1} without", line * 8e-6, on * 8e-6, off * 8e-6);
        }
    }

    #[test]
    fn random_loss_does_not_lower_the_rate() {
        // 60 Mbit line losing 15% at random (spec §3: the path's own random
        // loss does not lower the rate; REPAIR / ARQ cover it). Pacing covers
        // the path's own loss so delivery approaches (1 - p) of line rate.
        let mut c = Ctrl::new(1400, 24);
        let mut p = Policed::new(7_500_000.0, 1e12, 1e12, 286_000, 0.15);
        let t = p.drive(&mut c, 1, 10_000_000);
        let (b0, s0) = (p.rx_b, p.tx_p);
        p.drive(&mut c, t, t + 20_000_000);
        let rate = (p.rx_b - b0) as f64 / 20.0;
        let sent = (p.tx_p - s0) as f64 * 1400.0 / 20.0;
        assert!(rate > 0.8 * 7_500_000.0, "delivered {:.1} Mbps of the line's 60 x 0.85 = 51 (sent {:.1})", rate * 8e-6, sent * 8e-6);
        assert!(c.srtt() < 286_000 + 150_000, "srtt {} ms", c.srtt() / 1000);
    }

    #[test]
    fn a_low_rate_flow_does_not_end_the_restart_on_a_lossy_path() {
        // 70 Mbit link with 10% random loss: a 21 Mbps flow after idle must
        // not prematurely end Startup so a subsequent 60 Mbps flow delivers full rate.
        let mut c = Ctrl::new(1400, 23);
        let mut p = Policed::new(8_750_000.0, 1e12, 1e12, 285_000, 0.10);
        let t = p.drive(&mut c, 1, 8_000_000) + 6_000_000;
        p.offer = 21e6 / 8.0;
        let t = p.drive(&mut c, t, t + 5_000_000);
        p.offer = 0.0;
        let t = p.drive(&mut c, t, t + 4_000_000);
        p.offer = 60e6 / 8.0;
        let t = p.drive(&mut c, t, t + 1_000_000);
        let b0 = p.rx_b;
        p.drive(&mut c, t, t + 4_000_000);
        let rate = (p.rx_b - b0) as f64 / 4.0;
        assert!(rate > 0.8 * 7_500_000.0 * 0.9, "60 Mbps offered: {:.1} Mbps delivered, the path carries 54", rate * 8e-6);
    }

    #[test]
    fn fec_loss_covers_a_fresh_session_before_the_first_sample() {
        // a fresh session: no sample until 256 frames, but FEC must cover
        // the first losses of a slow-start TCP flow.
        let mut c = Ctrl::new(1400, 1);
        assert_eq!(c.fec_loss(LOSS_PRIOR), LOSS_PRIOR, "nothing seen: the prior");
        c.on_loss_anchor(0, 0);
        c.on_loss_anchor(10, 10);
        assert_eq!(c.fec_loss(LOSS_PRIOR), LOSS_PRIOR, "too few frames to say");
        c.on_loss_anchor(40, 38);
        assert!((c.fec_loss(LOSS_PRIOR) - 0.05).abs() < 1e-9, "2 of 40 lost: 5%");
        c.on_loss_anchor(80, 80);
        assert_eq!(c.fec_loss(LOSS_PRIOR), LOSS_PRIOR, "none of 80 lost: still the prior");
        assert_eq!(c.loss, 0.0);
        // the first sample takes over, clean or not
        c.on_loss_anchor(300, 300);
        assert_eq!(c.fec_loss(LOSS_PRIOR), 0.0, "256 clean frames: the estimate");
        let mut c = Ctrl::new(1400, 1);
        c.on_loss_anchor(0, 0);
        c.on_loss_anchor(256, 248);
        assert!((c.fec_loss(LOSS_PRIOR) - 8.0 / 256.0).abs() < 1e-9);
    }

    #[test]
    fn own_loss_leaves_out_the_overshoot() {
        // a full 60 Mbit policer (1 MB bucket) on a 100 Mbit line: what is
        // lost is our own probing into it, the line itself loses nothing
        // (lab eth0, 60 Mbps UDP upload: REPAIR sized from the estimate took
        // 3-6% of the uplink); with 3% random loss on top, that 3% stays
        for (rand, lo, hi) in [(0.0, 0.0, 0.002), (0.03, 0.015, 0.045)] {
            let mut c = Ctrl::new(1400, 12);
            let mut p = Policed::new(12_500_000.0, 7_500_000.0, 1_000_000.0, 286_000, rand);
            let mut t = p.drive(&mut c, 1, 10_000_000);
            let (mut peak, mut own) = (0.0f64, (f64::INFINITY, 0.0f64));
            while t < 30_000_000 {
                t = p.drive(&mut c, t, t + 100_000);
                peak = peak.max(c.loss);
                own = (own.0.min(c.own_loss()), own.1.max(c.own_loss()));
            }
            assert!(peak > rand + 0.01, "the overshoot never showed: peak {:.2}%", peak * 100.0);
            assert!(own.0 >= lo && own.1 <= hi, "random {}%: own loss {:.2}-{:.2}%", rand * 100.0, own.0 * 100.0, own.1 * 100.0);
        }
    }

    #[test]
    fn a_restart_cap_lifts_on_a_lossy_path() {
        // lab busy line, download losing ~15%: a 60 Mbps UDP flow after an
        // idle restart following a 22 Mbps one; the cap at 1.25x the old
        // estimate lifts after two rounds delivering 10% over it, which a
        // path losing 15% can never do (1.25 x 0.85 = 1.06): Startup held
        // at 35 for good where the path carried 55
        let mut c = Ctrl::new(1400, 30);
        let mut p = Policed::new(7_500_000.0, 1e12, 1e12, 286_000, 0.15);
        p.offer = 22e6 / 8.0;
        let t = p.drive(&mut c, 1, 6_000_000);
        p.offer = 0.0;
        let t = p.drive(&mut c, t, t + 6_000_000);
        p.offer = 60e6 / 8.0;
        let t = p.drive(&mut c, t, t + 1_500_000);
        let b0 = p.rx_b;
        p.drive(&mut c, t, t + 3_000_000);
        let rate = (p.rx_b - b0) as f64 / 3.0;
        assert!(rate > 0.8 * 7_500_000.0 * 0.85, "60 Mbps offered on a 60 Mbit path losing 15%: {:.1} Mbps delivered", rate * 8e-6);
    }

    #[test]
    fn app_limited_samples_do_not_collapse_estimate() {
        let mut c = Ctrl::new(1400, 4);
        let cap = 5_000_000.0;
        let mut rx = 0.0;
        let t = drive(&mut c, cap, 300_000, 6_000_000, 1, &mut rx);
        let bw0 = c.bw();
        assert!(bw0 > 0.8 * cap);
        // 5 s of a sender that only trickles (TCP stalled): app-limited
        let mut t = t;
        let mut rxb = rx as u64;
        while t < 11_000_000 {
            c.set_app_limited();
            c.on_send(t, 1400);
            rxb += 1400;
            c.on_rtt(t, 300_000);
            c.on_report(t, t, rxb, rxb / 1400);
            t += 10_000;
        }
        assert!(c.bw() > 0.8 * bw0, "estimate collapsed to {} from {}", c.bw(), bw0);
    }
}
