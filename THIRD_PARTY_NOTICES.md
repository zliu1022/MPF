# Third-Party Notices and Patent Disclosures

All original source code in this repository (`MPF`) is licensed under the
**MIT License** (see `LICENSE`). No third-party source code is vendored or
copied into this repository; external libraries are linked via Cargo from
crates.io at build time.

When distributing compiled binaries of `MPF`, include `LICENSE`,
`THIRD_PARTY_NOTICES.md`, and `licenses/APACHE-2.0.txt` to satisfy the
attribution and license-text requirements of the linked dependencies below.

---

## Linked Dependencies

### 1. `raptorq` (v2.0.2)
- **Author**: Christopher Berner
- **License**: Apache License, Version 2.0 (Apache-2.0)
- **Repository**: https://github.com/cberner/raptorq
- **Crate**: https://crates.io/crates/raptorq
- **License Text**: [licenses/APACHE-2.0.txt](licenses/APACHE-2.0.txt) (https://www.apache.org/licenses/LICENSE-2.0)
- **Role**: RFC 6330 RaptorQ forward error correction encoder and decoder.

### 2. `libc` (v0.2)
- **Authors**: The Rust Project Developers
- **License**: MIT OR Apache-2.0
- **Repository**: https://github.com/rust-lang/libc
- **Crate**: https://crates.io/crates/libc
- **Role**: Raw FFI bindings to platform system libraries (POSIX/Linux sockets,
  TUN ioctls, signal handling).

---

## Patent Notice (RFC 6330 / RaptorQ)

`MPF` uses RaptorQ (IETF RFC 6330) for forward error correction via the
external `raptorq` crate. Third-party intellectual property rights (IPR) and
patent disclosures related to RFC 6330 are registered with the IETF:

- https://datatracker.ietf.org/ipr/ (search for RFC 6330)

Neither the MIT License of `MPF` nor the Apache-2.0 License of the `raptorq`
crate grants a license to third-party patents. Users and distributors are
solely responsible for evaluating any applicable patent rights or licensing
requirements for their jurisdictions and use cases.

---

## Standards & Public Algorithms Implemented in `MPF`

The following standard protocols and public algorithms are implemented directly
in `MPF` (MIT-licensed original Rust code):

- **SipHash-2-4** (`src/siphash.rs`): Jean-Philippe Aumasson & Daniel J.
  Bernstein (public specification and reference test vectors).
- **FNV-1a 64-bit** (`src/classify.rs`): Public-domain hash constants.
- **xorshift64\*** (`src/util.rs`): Standard PRNG for simulation harness.
- **IETF RFCs**: RFC 1071 (Internet checksum), RFC 1624 (incremental checksum),
  RFC 1812 (ICMP error format), RFC 2018 (TCP SACK), RFC 3135 (split-TCP PEP),
  RFC 6298 (TCP RTO in simulation), RFC 8289 (CoDel), RFC 9000 & RFC 9369
  (QUIC Initial packet recognition).

---

## Static Binary Runtime Components

Statically linked Linux release binaries built via `scripts/build-release.sh`
also include the following standard toolchain runtime libraries:

- **musl libc**: MIT License (Copyright © 2005-2020 Rich Felker, et al.,
  https://musl.libc.org/). Permission notice follows the standard MIT License
  terms in `LICENSE`.
- **Rust Standard Library (`std`, `core`, `alloc`)**: Dual-licensed under
  MIT OR Apache-2.0 (Copyright The Rust Project Developers,
  https://www.rust-lang.org/).

---

## Trademarks

All third-party trademarks, product names, and hardware model names mentioned
in this repository (such as Linux, OpenWrt, Raspberry Pi, Docker, Intel, and
Apple Silicon) belong to their respective owners and are used solely to
describe compatibility; no affiliation or endorsement is implied.
