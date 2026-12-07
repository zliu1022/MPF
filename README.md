<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/mpf-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/mpf-logo-light.svg">
    <img alt="MPF — Multi-Path FEC for Every Router" src="assets/mpf-logo-light.svg" width="480">
  </picture>
</p>

<p align="center">
  <strong>English</strong> · <a href="README_zh.md">简体中文</a>
</p>

# MPF — Multi-Path FEC Link Aggregator

**MPF** is a lightweight multi-path Forward Error Correction (FEC) link aggregator written in Rust. It combines multiple independent uplinks (e.g., Ethernet, Wi-Fi, 4G/5G cellular modems) concurrently into a single low-latency Layer-3 virtual link, using RaptorQ FEC, selective ARQ, per-link BBR-class rate control, optional TCP offload (stream mode), and QUIC fallback.

- **Pure MIT source code**: All code in this repository is original MIT-licensed Rust. External crates (`raptorq`, `libc`) are linked via Cargo from crates.io; nothing is vendored.
- **Simple quick start**: Runs with a built-in default key (`plain:mpf`) for initial testing and ships as static single-file binaries for Linux.

---

## Features

- **Dual-Plane Traffic Classification**: Interactive traffic (ICMP, DNS, TCP SYN/FIN/RST, small UDP, DSCP EF/CS6+) rides a duplicated low-latency `DIRECT` plane; bulk data rides a paced `BULK` plane with RaptorQ FEC + SACK-driven ARQ.
- **Per-Link BBR-Class Rate Control**: Independent rate controller per uplink with bandwidth allocation proportional to BDP, standing-queue control, random-loss immunity (steady path loss is absorbed by FEC/ARQ without collapsing throughput), and fast idle restart.
- **TCP Offload (Optional)**: Transparent split-TCP acceleration (`tcp_offload=1`, `tcp_offload_mode=stream`) carrying LAN TCP streams directly inside aggregated DATA frames on high-RTT or lossy paths, with automatic `iptables` cleanup and optional QUIC fallback (`quic_fallback=1`).
- **Tiny Dependency Footprint**: Only two runtime crates (`raptorq 2.0` and `libc 0.2`) and zero transitive runtime dependencies.
- **Built-In Simulation Bench**: Reproducible userspace multi-link simulation (`mpf bench`) requiring no root privileges or TUN devices.

---

## Supported Platforms

| Platform | Rust Target Triple | Binary Role |
|---|---|---|
| **x86_64 Linux** (servers, PCs, x86 routers) | `x86_64-unknown-linux-musl` | Full aggregator (client & server), bench |
| **Raspberry Pi 3 / 4 / 5 / Zero 2 W (64-bit OS)** & ARM64 Linux | `aarch64-unknown-linux-musl` | Full aggregator (client & server), bench |
| **ARMv7 Linux / OpenWrt routers** & **Raspberry Pi 2 / 3 (32-bit OS)** | `armv7-unknown-linux-musleabihf` | Full aggregator (client & server), bench |
| **macOS** (Apple Silicon / Intel) | Native host target | Unit tests, `mpf bench`, `mpf codec-bench`, cross-compilation |

All Linux release binaries are statically linked against `musl` using `rust-lld`: drop a single binary onto any matching Linux system with `/dev/net/tun` and run.

---

## Quick Start

### 1. Build (Native or Cross-Compile)

Requires **Rust >= 1.88** (latest stable via `rustup` recommended).

```sh
# Native build on Linux (x86_64, Raspberry Pi, or ARMv7):
cargo build --release

# Cross-compile static Linux binaries from macOS or x86_64 Linux:
rustup target add x86_64-unknown-linux-musl armv7-unknown-linux-musleabihf aarch64-unknown-linux-musl
GATE=0 sh scripts/build-release.sh
```

See [docs/install.md](docs/install.md) for detailed installation, routing, OpenWrt, and `systemd` setup across `x86_64`, Raspberry Pi (32-bit & 64-bit), and `armv7`.

### 2. Minimal Server Configuration

Copy `conf/server.example.conf` (or create `/etc/mpf/server.conf`):

```ini
role=server
listen=0.0.0.0:9494
tun_name=mpf0
```

Run on the server (Linux, root / `CAP_NET_ADMIN`):

```sh
sudo mpf run --config /etc/mpf/server.conf
sudo ip addr add 10.99.0.1/30 dev mpf0
```

### 3. Minimal Client Configuration

Copy `conf/client.example.conf` (or create `/etc/mpf/client.conf`), replacing `peer=` with your server's IP and `link=` with your uplink interface(s):

```ini
role=client
peer=203.0.113.10:9494
link=eth0
link=wlan0
tun_name=mpf0
```

Run on the client:

```sh
sudo mpf run --config /etc/mpf/client.conf
sudo ip addr add 10.99.0.2/30 dev mpf0
ping -c 4 10.99.0.1
```

### Configuration & Pre-Shared Key

- **Layering**: Built-in defaults (`conf/default.conf`) → `--config FILE` (repeatable; a later file's `link=` lines replace earlier files' `link=` group) → CLI overrides (`--key=value`, e.g. `--flush-ms=4`).
- **Validate without starting**: `mpf check-config /etc/mpf/client.conf` (exit `0` = valid, `2` = invalid).
- **Pre-shared key (`key=`)**: MPF authenticates every frame with a 64-bit SipHash-2-4 MAC. For quick first-time testing, `key=` defaults to `plain:mpf` when omitted. **Before exposing a server on the public internet**, generate a random 128-bit key and set it on both ends:
  ```sh
  openssl rand -hex 16
  # Add to both server.conf and client.conf:
  # key=<32-hex-chars>
  ```
- **Note**: MPF authenticates frames with SipHash-2-4 and does **not** encrypt payloads. Use application-layer encryption (such as TLS or SSH) over the aggregated link when confidentiality is required.

---

## Testing, Benchmarks & Real-Kernel Lab

```sh
# Unit tests
cargo test

# RaptorQ single-thread codec microbenchmark
cargo run --release -- codec-bench

# Userspace multi-link simulation bench (no root or TUN needed)
cargo run --release -- bench --scenario S2c_single_300rtt --no-out
cargo run --release -- bench --quick --no-out
```

---

## Documentation

- [README_zh.md](README_zh.md): 中文使用与架构说明。
- [docs/install.md](docs/install.md): Native build, cross-compilation (`x86_64`, `armv7`, Raspberry Pi 32-bit/64-bit), routing, `systemd`, and OpenWrt setup.
- [docs/data-plane-spec.md](docs/data-plane-spec.md): Normative wire protocol v3 and data-plane specification.
- [conf/default.conf](conf/default.conf): Complete reference of every configuration key and default value.
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): External dependency licenses, runtime notices, and patent disclosures.

---

## License & Dependencies

- **MPF** is licensed under the **[MIT License](LICENSE)**.
- External dependencies are linked via Cargo from crates.io (not vendored in this repository):
  - [`raptorq` 2.0](https://github.com/cberner/raptorq) by Christopher Berner — **[Apache-2.0](licenses/APACHE-2.0.txt)**
  - [`libc` 0.2](https://github.com/rust-lang/libc) — **MIT OR Apache-2.0**
- See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for static binary runtime notices (`musl`, Rust `std`) and third-party trademark disclaimers.

### Patent Notice

MPF v0.1 uses RaptorQ (RFC 6330) for forward error correction via the external `raptorq` crate. Third-party IPR/patent disclosures related to RFC 6330 are listed in the [IETF IPR database](https://datatracker.ietf.org/ipr/). Neither the MIT License nor the Apache-2.0 License grants third-party patent rights; users are responsible for evaluating patent applicability for their use case.
