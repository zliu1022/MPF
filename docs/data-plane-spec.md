# MPF Data-Plane Specification (Wire Protocol v3)

This document states the normative constraints of the MPF data plane. Every
requirement is a **MUST** unless marked **SHOULD**.

## 1. Traffic Planes and Classification

- Two planes: **DIRECT** (interactive and control traffic) and **BULK** (data).
  Classification is per-packet without manual switches; distinctions that
  cannot be reliably inferred from packet headers are not made.
- **DIRECT** MUST carry: ICMP/ICMPv6, DNS, TCP SYN/FIN/RST, **pure TCP ACKs**,
  QUIC handshake packets, DSCP EF/CS6+, and small UDP datagrams (`<= direct_max`).
  - Each DIRECT frame is sent immediately without entering any bulk queue.
  - Frames are duplicated across the top two alive links and deduplicated at
    the receiver via a sliding window.
  - When only one link is alive, non-TCP DIRECT frames are duplicated on that
    link (TCP segments rely on TCP's own retransmission and are not duplicated
    on a lone link).
  - Copy count scales with measured link loss (max of DATA loss estimate and
    overall frame loss) so the probability of losing all copies stays below
    0.1%, capped at 4 copies.
- **BULK** carries all remaining packets with 1:1 packet-to-frame encapsulation
  (one IP packet = one DATA frame; no stream-to-block re-chunking).
  - Exception: packets larger than `inner_max` (1374 bytes at `wire_max=1400`)
    are split into two halves when the peer advertises `FEAT_SPLIT` in `HELLO`.
    Each half rides its own DATA frame (tail half prefixed with `0x01`,
    consecutive `seq`) inside FEC groups; the receiver reassembles them in
    order and discards orphaned halves. This avoids underlay IP fragmentation
    for large QUIC (1440–1452 B) or encapsulated inner-L3 (e.g. 1480 B) packets.
- **TCP offload stream mode** (`tcp_offload=1`, `tcp_offload_mode=stream`) sends
  early request bytes alongside `OPEN` (up to 64 KiB before `OPEN_OK`) so short
  connections do not wait an extra RTT before transmitting their first payload.
  Data arriving before `OPEN` is dropped without resetting the stream and
  re-sent with `OPEN`.
- **QUIC fallback** (`quic_fallback=1`, client only, when TCP offload is active):
  client QUIC Initial datagrams to UDP/443 of offloaded destinations (long
  header, known QUIC v1/v2 Initial type, `>= 1200` bytes) receive an immediate
  ICMP Port Unreachable and are dropped so browsers fall back to offloaded TCP.
  Bypassed if rules are inactive, destination is excluded, port 443 is in
  `tcp_offload_skip_ports`, or active offloaded connections reach 15/16 of
  `tcp_offload_max`. If no offloaded TCP follows within 3 s of initial refusal
  while QUIC Initials keep arriving, that client/destination pair is allowed
  through for 10 minutes so QUIC-only applications are never blocked.

## 2. Wire Frames (Protocol v3: 4-Byte Header + 8-Byte SipHash-2-4 MAC)

| Frame | Contents | Cadence |
|---|---|---|
| `DATA` | Global `seq (u32)` + group offset + raw IP packet (or stream record) | One frame per bulk packet |
| `ACK` | Cumulative ACK + 64-bit SACK bitmap + receiver timestamp + cumulative delivered bytes + per-link received packet counts. When negotiated via `HELLO`: per-link newest received `seq` and dwell age (`FEAT_LINK_HI`), a second 64-bit SACK bitmap scanning holes beyond `cum + 64` (`FEAT_SACK2`), and sender-measured per-link loss in permille (`FEAT_LOSS`). | Every `ack_every` DATA frames (default 8) or `<= ack_ms` (default 10 ms), whichever comes first; always sent via DIRECT |
| `REPAIR` | Group first `seq` + `k` + symbol size `t` + `esi` + RaptorQ repair symbol | Emitted after each group of `G` DATA frames according to `R` |
| `DIRECT` / `PROBE` / `PROBE_ACK` / `HELLO` / `HELLO_ACK` | Interactive frames, liveness/RTT probes, and session/feature handshake | Event-driven / probe timers |

The ACK generator MUST run independently of the FEC decoder worker pool and
MUST NEVER block on decoding or TUN delivery.

## 3. Sender

- **Single rate controller per link** (BBR-class):
  - Each ACK yields a `(delivered_bytes, rtt)` sample; `bw` is the windowed
    maximum delivery rate over 10 RTT rounds; `min_rtt` is the 10 s windowed
    minimum.
  - ProbeBW pacing gain cycle: `1.25 / 0.75 / 1.0 x 6`.
  - Startup gain `2.0`; exits on 3 consecutive full rounds with `< 25%`
    delivery growth (rounds sending `< 3/4` of pacing without queueing, or
    rounds held below doubling by a restart cap, do not count), excess loss, or
    sustained forward one-way delay increase above `max(min_owd_10s, entry_level)`
    where `entry_level` is the minimum of the first 4 Startup OWD samples.
  - If a ProbeBW probe finds headroom while `bw` is below 85% of the best
    backlogged estimate of this direction over the last 5 minutes (or the
    restart reference within 30 s when no own bulk estimate exists), re-enter
    Startup (capped at `1.25x` that reference) unless bound by a loss ceiling or
    recent standing-queue trigger.
  - Inflight cap is `2 x BDP`; frames sent prior to a link's newest
    acknowledged frame are excluded from inflight (`rate_inflight_rack`).
  - Startup `bw` has a floor of 10 packets per RTT (`rate_start_floor`) so
    probe-only idle samples never pin a fresh link near zero.
  - In multi-link operation, each link derives its RTT sample from its own
    newest received `seq` (`FEAT_LINK_HI`).
- **Standing-queue ceiling**:
  - When a link's minimum forward OWD across a full round exceeds its 30 s
    baseline by `max(100 ms, min_rtt / 2)`, cap inflight to
    `delivered / (1 - loss) * (rtt_without_queue + threshold / 2)` (disabled in
    the first two ProbeBW rounds while Startup's queue drains).
  - If reducing inflight fails to reduce OWD while delivery drops below 85%,
    treat the added delay as a baseline path change, lift the ceiling, and
    reset the OWD baseline.
- **Loss handling**:
  - Steady random path loss MUST NOT reduce the sending rate; it is covered by
    `REPAIR` and `ARQ`, and pacing/cwnd compensate by `1 / (1 - p)` (up to 30%
    cover) where `p` is the minimum round loss over recent rounds
    (`rate_cover`, `rate_start_cover`).
  - Excess loss above the path's baseline lowers a loss ceiling (`bw_lo`) to
    actual delivery, then regrows round by round (with fast regrowth after
    isolated burst loss on low-loss links, and undo verification if lower-rate
    rounds keep losing the same fraction). All thresholds are configurable via
    `rate_*` keys.
- **Dedicated pacer thread**:
  - Byte-token pacer scheduled on absolute timestamps (no coarse sleep polling).
  - During a fresh session's Startup, if the ingress FIFO head has waited
    `>= 2 ms` while the path has no queue or loss ceiling, temporarily boost
    pacing/cwnd (up to `fifo_drain_pct`%) to drain slow-start bursts without
    stalling inner congestion controllers; optionally follow non-TCP arrival
    rates (`fifo_follow`).
- **Retransmission window (ARQ)**:
  - Bounded at `2 x BDP` of unacknowledged DATA frames.
  - Holes reported by SACK are retransmitted on the alive link with the lowest
    smoothed RTT.
  - For FEC groups carrying only passable UDP packets with pending `REPAIR`,
    ARQ waits for `REPAIR` arrival before retransmitting (`arq_fec_wait`).
- **FEC (RaptorQ, RFC 6330)**:
  - Every `G` consecutive DATA frames (`fec_group`, default 32) form one source
    block (padded to symbol size); repair count `R` is sized from the loss
    estimate: `R = ceil(G * p * 1.5 + 1.3 * sqrt(G * p * (1 - p)))`, decaying
    to `R = 0` on clean paths.
  - Before the first loss window completes on a fresh session, use observed
    early loss floored at `loss_prior_pm` (default 1%).
  - Under light load, partial groups below half-full close after `group_age_ms`
    (default 10 ms) so low-rate flows do not wait for a full group.
  - Pure TCP-offload stream groups skip `REPAIR` when loss is below
    `stream_repair_pct` (default 10%), letting the stream layer recover sparse
    holes end-to-end.
- **Single legal drop point**:
  - The TUN ingress FIFO (adaptive depth `~2 x BDP`) with CoDel-style standing
    queue shedding. Drops evict the oldest packet of the heaviest 5-tuple flow
    (`fifo_fat_drop`) so low-rate media is not penalized by bulk queues. All
    internal engine queues are bounded with backpressure.
- **Multi-link scheduling**:
  - One rate controller per link; traffic share is proportional to each link's
    measured BDP.

## 4. Receiver

- Ordered delivery by global `seq` with hole hold bounded to `<= 1 RTT` (or
  `hold_ms` if set) while SACK drives ARQ and `REPAIR` fills holes as soon as
  enough symbols arrive.
- Plain application UDP packets (`udp_lost_pass=1`, e.g. RTP/SRT/QUIC) wait only
  for holes that may still be in flight on slower links; once every recently
  active link has delivered a newer `seq`, waiting UDP packets wait
  `pass_wait_ms` (default 30 ms) for FEC repair and then deliver past the hole.
  TCP and encapsulated L3/transport protocols (IPsec, L2TP, DTLS, GRE/UDP)
  always remain strictly in-order.
- FEC decoding runs on a dedicated worker pool and never blocks packet delivery
  or ACK generation.
- All receiver state (reorder window, deduplication window, active decoder
  groups, buffered bytes) is strictly bounded.

## 5. Session and Operations

- Fixed client UDP source ports (`9490 + link_id` for flow 0;
  `9500 + 16 * link_id + flow` for additional flows) preserve wire 5-tuples
  across restarts.
- Session epoch/generation changes reset state cleanly on both ends.
- Every `stats_ms`, print one JSON status line to stdout containing at least
  `wire_tx_bytes`, `wire_rx_bytes`, `tun_rx_bytes`, `tun_tx_bytes`, `ack_tx`,
  `repair_tx`, and `retx`.
- Frames are authenticated with SipHash-2-4 MAC (no payload encryption; header
  bit 7 is reserved for a future encryption layer).

## 6. Simulation Bench Gate

- Gate scenario `S2c_single_300rtt`: single 40 Mbps link, 300 ms RTT, 1%
  downlink loss, 4 upload + 4 download synthetic RFC 6298 TCP flows, 50 ms ping.
  Pass criteria: steady-state (last 10 s) throughput `>= 20 Mbps` in both
  directions and ping `p95 <= raw + 50 ms`.
- Regression scenarios include `S1_idle_latency`, `S6_link_failure`,
  `S8_idle_traffic`, and `S9_loaded_interactive`.
