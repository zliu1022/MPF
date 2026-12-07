// Codec microbenchmark: RaptorQ encode/decode throughput of the exact block
// shapes the tunnel uses. Measures single-thread Mbps/core across typical
// block sizes (useful for sizing on ARMv7, Raspberry Pi, and x86_64 hosts).

use raptorq::{EncodingPacket, ObjectTransmissionInformation, PayloadId, SourceBlockDecoder, SourceBlockEncoder};

use crate::util::{mono_us, Rng};

fn oti(padded: usize, sym: u16) -> ObjectTransmissionInformation {
    ObjectTransmissionInformation::new(padded as u64, sym, 1, 1, 8)
}

pub fn run() -> i32 {
    let sym: u16 = 1200;
    println!("mpf codec bench — symbol={sym}B, single thread");
    println!("| K  | repair | encode | decode(all-src) | decode(drop=r, RaptorQ) |");
    println!("|----|--------|--------|-----------------|--------------------------|");
    for (k, r) in [(16usize, 2u32), (32, 3), (32, 8), (48, 6)] {
        let mut rng = Rng::new(0xBEEF ^ (k as u64) ^ ((r as u64) << 8));
        let padded = k * sym as usize;
        let mut data = vec![0u8; padded];
        for b in data.iter_mut() {
            *b = rng.next_u64() as u8;
        }
        let cfg = oti(padded, sym);

        // encode: intermediate symbols + r repair packets per block
        let t0 = mono_us();
        let mut blocks = 0u64;
        let mut repair_sets: Vec<Vec<EncodingPacket>> = Vec::new();
        while mono_us() - t0 < 1_500_000 {
            let enc = SourceBlockEncoder::new(0, &cfg, &data);
            let rp = enc.repair_packets(0, r);
            if repair_sets.len() < 8 {
                repair_sets.push(rp);
            }
            blocks += 1;
        }
        let enc_us = mono_us() - t0;
        let enc_mbps = blocks as f64 * padded as f64 * 8.0 / enc_us as f64;

        // decode fast path: all K source symbols present (memcpy assembly)
        let t0 = mono_us();
        let mut fast = 0u64;
        let mut sink = 0u64;
        while mono_us() - t0 < 700_000 {
            let mut out = Vec::with_capacity(padded);
            for i in 0..k {
                out.extend_from_slice(&data[i * sym as usize..(i + 1) * sym as usize]);
            }
            sink += out[0] as u64;
            fast += 1;
        }
        let fast_us = mono_us() - t0;
        let fast_mbps = fast as f64 * padded as f64 * 8.0 / fast_us as f64;

        // full decode: drop r source symbols, decode with repair
        let t0 = mono_us();
        let mut dec = 0u64;
        while mono_us() - t0 < 1_500_000 {
            let rp = &repair_sets[(dec as usize) % repair_sets.len()];
            let mut d = SourceBlockDecoder::new(0, &cfg, padded as u64);
            let mut pkts: Vec<EncodingPacket> = Vec::with_capacity(k);
            // drop the first r source symbols
            for i in (r as usize)..k {
                pkts.push(EncodingPacket::new(
                    PayloadId::new(0, i as u32),
                    data[i * sym as usize..(i + 1) * sym as usize].to_vec(),
                ));
            }
            for p in rp.iter().take(r as usize) {
                pkts.push(EncodingPacket::new(p.payload_id().clone(), p.data().to_vec()));
            }
            let out = d.decode(pkts).expect("decode");
            assert_eq!(out.len(), padded);
            dec += 1;
        }
        let dec_us = mono_us() - t0;
        let dec_mbps = dec as f64 * padded as f64 * 8.0 / dec_us as f64;

        println!(
            "| {k:2} | {r:6} | {enc_mbps:6.0} Mbps | {fast_mbps:9.0} Mbps | {dec_mbps:8.0} Mbps |{}",
            if sink == u64::MAX { "!" } else { "" }
        );
    }
    println!("\n(encode = intermediate-symbol gen + repair emission; source symbols are zero-cost slices)");
    0
}
