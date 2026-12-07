// TCP MSS clamping on SYN / SYN-ACK. One IP packet rides one DATA frame, so
// endpoints must never emit segments larger than the frame can carry inside
// the underlay MTU. Rewriting the MSS option in both directions' SYNs keeps
// every TCP segment within `inner_max` without IP fragmentation.

/// Clamp the MSS option of a TCP SYN so a full segment fits in `inner_max`
/// bytes of IP packet. Returns true if the packet was modified (checksum
/// fixed incrementally, RFC 1624).
pub fn clamp(pkt: &mut [u8], inner_max: usize) -> bool {
    if pkt.is_empty() {
        return false;
    }
    let (l4, hdrs) = match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 || pkt[9] != 6 {
                return false;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if ihl < 20 || frag & 0x1fff != 0 {
                return false;
            }
            (ihl, 40)
        }
        6 => {
            if pkt.len() < 40 || pkt[6] != 6 {
                return false;
            }
            (40, 60)
        }
        _ => return false,
    };
    if pkt.len() < l4 + 20 || inner_max <= hdrs {
        return false;
    }
    let mss_max = (inner_max - hdrs).min(u16::MAX as usize) as u16;
    let tcp = &mut pkt[l4..];
    if tcp[13] & 0x02 == 0 {
        return false; // not a SYN
    }
    let doff = ((tcp[12] >> 4) as usize) * 4;
    if doff < 20 || tcp.len() < doff {
        return false;
    }
    let mut i = 20;
    while i < doff {
        match tcp[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= doff {
                    break;
                }
                let len = tcp[i + 1] as usize;
                if len < 2 || i + len > doff {
                    break;
                }
                if kind == 2 && len == 4 {
                    let old = u16::from_be_bytes([tcp[i + 2], tcp[i + 3]]);
                    if old <= mss_max {
                        return false;
                    }
                    tcp[i + 2..i + 4].copy_from_slice(&mss_max.to_be_bytes());
                    let c = u16::from_be_bytes([tcp[16], tcp[17]]);
                    tcp[16..18].copy_from_slice(&csum_replace(c, old, mss_max).to_be_bytes());
                    return true;
                }
                i += len;
            }
        }
    }
    false
}

/// RFC 1624 eqn 3: HC' = ~(~HC + ~m + m').
fn csum_replace(hc: u16, old: u16, new: u16) -> u16 {
    let mut sum = (!hc as u32) + (!old as u32 & 0xffff) + new as u32;
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ones_sum(mut sum: u32, b: &[u8]) -> u32 {
        for ch in b.chunks(2) {
            let w = if ch.len() == 2 { u16::from_be_bytes([ch[0], ch[1]]) } else { (ch[0] as u16) << 8 };
            sum += w as u32;
        }
        sum
    }

    fn fold(mut sum: u32) -> u16 {
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn tcp_csum_v4(pkt: &[u8]) -> u16 {
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let tcp = &pkt[ihl..];
        let mut s = ones_sum(0, &pkt[12..20]);
        s += 6 + tcp.len() as u32;
        let mut t = tcp.to_vec();
        t[16] = 0;
        t[17] = 0;
        fold(ones_sum(s, &t))
    }

    fn syn_v4(mss: u16, flags: u8) -> Vec<u8> {
        // IPv4 + TCP with options: MSS, NOP, WS, SACK-perm, TS
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[13] = flags;
        let mut opts = vec![2, 4];
        opts.extend_from_slice(&mss.to_be_bytes());
        opts.extend_from_slice(&[1, 3, 3, 7, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0]);
        tcp.extend_from_slice(&opts);
        tcp[12] = ((tcp.len() / 4) as u8) << 4;
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&[10, 99, 0, 2]);
        ip[16..20].copy_from_slice(&[203, 0, 113, 34]);
        ip.extend_from_slice(&tcp);
        let c = tcp_csum_v4(&ip);
        ip[36..38].copy_from_slice(&c.to_be_bytes());
        ip
    }

    #[test]
    fn clamps_syn_and_fixes_checksum() {
        let mut p = syn_v4(1460, 0x02);
        assert!(clamp(&mut p, 1374));
        assert_eq!(u16::from_be_bytes([p[42], p[43]]), 1334);
        assert_eq!(u16::from_be_bytes([p[36], p[37]]), tcp_csum_v4(&p));

        let mut sa = syn_v4(1460, 0x12); // SYN-ACK
        assert!(clamp(&mut sa, 1240));
        assert_eq!(u16::from_be_bytes([sa[36], sa[37]]), tcp_csum_v4(&sa));
    }

    #[test]
    fn leaves_small_mss_and_non_syn_alone() {
        let mut p = syn_v4(1200, 0x02);
        let orig = p.clone();
        assert!(!clamp(&mut p, 1374));
        assert_eq!(p, orig);

        let mut a = syn_v4(1460, 0x10); // pure ACK carrying an MSS-looking option
        assert!(!clamp(&mut a, 1374));

        // truncations never panic
        let full = syn_v4(1460, 0x02);
        for l in 0..full.len() {
            let mut t = full[..l].to_vec();
            let _ = clamp(&mut t, 1000);
        }
    }
}
