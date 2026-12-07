// SipHash-2-4 (Aumasson & Bernstein) — used as the per-packet MAC.
// Hand-rolled to keep the dependency set at raptorq+libc only; verified
// against the reference test vectors from the SipHash paper appendix.

#[inline(always)]
fn sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13);
    v[1] ^= v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16);
    v[3] ^= v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21);
    v[3] ^= v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17);
    v[1] ^= v[2];
    v[2] = v[2].rotate_left(32);
}

pub fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
    let mut v = [
        k0 ^ 0x736f6d6570736575,
        k1 ^ 0x646f72616e646f6d,
        k0 ^ 0x6c7967656e657261,
        k1 ^ 0x7465646279746573,
    ];

    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let m = u64::from_le_bytes(c.try_into().unwrap());
        v[3] ^= m;
        sip_round(&mut v);
        sip_round(&mut v);
        v[0] ^= m;
    }

    let rem = chunks.remainder();
    let mut last = (data.len() as u64) << 56;
    for (i, b) in rem.iter().enumerate() {
        last |= (*b as u64) << (8 * i);
    }
    v[3] ^= last;
    sip_round(&mut v);
    sip_round(&mut v);
    v[0] ^= last;

    v[2] ^= 0xff;
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);

    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// Derive a 16-byte wire key from a passphrase (convenience helper for
/// `key=plain:<passphrase>`; prefer a random 32-hex key in production).
pub fn derive_key(pass: &str) -> [u8; 16] {
    const K: [u8; 16] = *b"mpf-keyderive-v1";
    let h1 = siphash24(&K, pass.as_bytes());
    let h2 = siphash24(&K, &h1.to_le_bytes());
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&h1.to_le_bytes());
    out[8..].copy_from_slice(&h2.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reference vectors from the SipHash paper (key = 00 01 .. 0f,
    // message = first n bytes of 00 01 02 ..).
    const VECTORS: [u64; 10] = [
        0x726fdb47dd0e0e31,
        0x74f839c593dc67fd,
        0x0d6c8009d9a94f5a,
        0x85676696d7fb7e2d,
        0xcf2794e0277187b7,
        0x18765564cd99a68d,
        0xcbc9466e58fee3ce,
        0xab0200f58b01d137,
        0x93f5f5799a932462,
        0x9e0082df0ba9e4b0,
    ];

    #[test]
    fn reference_vectors() {
        let mut key = [0u8; 16];
        for (i, k) in key.iter_mut().enumerate() {
            *k = i as u8;
        }
        let mut msg = Vec::new();
        for (n, expect) in VECTORS.iter().enumerate() {
            assert_eq!(siphash24(&key, &msg), *expect, "vector {n}");
            msg.push(n as u8);
        }
    }

    #[test]
    fn key_sensitivity() {
        let k1 = [0u8; 16];
        let mut k2 = [0u8; 16];
        k2[0] = 1;
        assert_ne!(siphash24(&k1, b"hello"), siphash24(&k2, b"hello"));
        assert_ne!(siphash24(&k1, b"hello"), siphash24(&k1, b"hellp"));
    }
}
