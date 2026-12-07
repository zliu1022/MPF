// Global counters. Everything is a relaxed AtomicU64; snapshots are
// assembled into a compact JSON line for the periodic stats log and for
// the bench harness.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

macro_rules! stats_struct {
    ($($name:ident),+ $(,)?) => {
        #[derive(Default)]
        pub struct Stats {
            $(pub $name: AtomicU64,)+
        }
        impl Stats {
            /// `offload`: include the `tcpo_*` counters. A build that does
            /// not enable TCP offload prints the same line as one without it.
            pub fn json(&self, offload: bool) -> String {
                let mut s = String::with_capacity(1024);
                s.push('{');
                let mut first = true;
                $(
                    if offload || !stringify!($name).starts_with("tcpo_") {
                        if !first { s.push(','); }
                        first = false;
                        s.push_str(concat!("\"", stringify!($name), "\":"));
                        s.push_str(&self.$name.load(Relaxed).to_string());
                    }
                )+
                let _ = first;
                s.push('}');
                s
            }
        }
    };
}

stats_struct!(
    // tun side
    tun_rx_pkts,
    tun_rx_bytes,
    tun_tx_pkts,
    tun_tx_bytes,
    // wire totals
    wire_tx_pkts,
    wire_tx_bytes,
    wire_rx_pkts,
    wire_rx_bytes,
    // per-type tx
    direct_tx,
    direct_dup_tx,
    data_tx,
    retx,
    repair_tx,
    probe_tx,
    ack_tx,
    hello_tx,
    oversize_tx,
    // per-type rx
    direct_rx,
    direct_dup_drop,
    data_rx,
    data_dup_drop,
    repair_rx,
    probe_rx,
    ack_rx,
    hello_rx,
    // sender
    bulk_q_drop,
    mss_clamped,
    groups_tx,
    tx_empty, // pacer turns where the link due to send had nothing it may send
    // receiver
    fec_recovered,
    fec_fail,
    hole_skip,
    late_deliver,
    early_deliver, // UDP handed over past holes known to be lost (udp_lost_pass)
    giveup,
    retx_late,
    retx_fill_n,
    retx_fill_us,
    retx_fill_max_us,
    // session / drops
    session_resets,
    parse_drop,
    epoch_drop,
    send_err,
    // client link health
    rebinds,
    half_open,
    // packets over inner_max sent as two halves (each in an FEC group;
    // engine SPLIT_TAIL), halves joined back for the tun, halves dropped
    // without their other half
    split_tx,
    split_rx,
    split_drop,
    // TCP offload (src/offload.rs)
    tcpo_accept,
    tcpo_open_ok,
    tcpo_open_fail,
    tcpo_refused,
    tcpo_reset,
    tcpo_active,
    tcpo_up_bytes,
    tcpo_down_bytes,
    tcpo_rules,
    tcpo_rules_fix,
    // QUIC fallback (src/quicfb.rs): Initials refused with ICMP port
    // unreachable; destinations whose QUIC was let through (no TCP followed)
    tcpo_quic_refused,
    tcpo_quic_allowed,
    // TCP offload, stream mode (src/stream.rs). Offloaded bytes then never
    // touch the tun: tx/rx are stream data bytes sent (first transmission)
    // and accepted (new, in window); retx = records re-sent by the stream
    // layer's own fallback; drop = records refused (out of window, malformed,
    // no stream layer); q_bytes = the stream queue now (a gauge)
    tcpo_stream_tx_bytes,
    tcpo_stream_rx_bytes,
    tcpo_stream_retx,
    tcpo_stream_drop,
    tcpo_stream_q_bytes,
);

impl Stats {
    #[inline]
    pub fn add(field: &AtomicU64, v: u64) {
        field.fetch_add(v, Relaxed);
    }
    #[inline]
    pub fn bump(field: &AtomicU64) {
        field.fetch_add(1, Relaxed);
    }
    #[inline]
    pub fn sub(field: &AtomicU64, v: u64) {
        field.fetch_sub(v, Relaxed);
    }
    #[inline]
    pub fn get(field: &AtomicU64) -> u64 {
        field.load(Relaxed)
    }
    #[inline]
    pub fn set(field: &AtomicU64, v: u64) {
        field.store(v, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offload_counters_only_when_enabled() {
        let s = Stats::default();
        Stats::add(&s.tcpo_up_bytes, 7);
        let off = s.json(false);
        assert!(!off.contains("tcpo_"), "{off}");
        assert!(off.starts_with("{\"tun_rx_pkts\":0,") && off.ends_with("\"split_drop\":0}"), "{off}");
        let on = s.json(true);
        assert!(on.contains("\"tcpo_up_bytes\":7") && on.ends_with("\"tcpo_stream_q_bytes\":0}"), "{on}");
    }
}
