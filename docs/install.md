# Building and Installing MPF

This guide covers native compilation, cross-compilation, and deployment of **MPF** on:

- **x86_64 Linux** (cloud servers, desktops, x86 routers)
- **Raspberry Pi (64-bit OS / `aarch64`)** — Raspberry Pi 3, 4, 5, Zero 2 W running 64-bit Raspberry Pi OS / Ubuntu / Debian
- **Raspberry Pi (32-bit OS / `armv7`)** — Raspberry Pi 2, 3, Zero 2 W running 32-bit Raspberry Pi OS
- **ARMv7 Linux / OpenWrt routers** (`armv7` hard-float, static `musl` binary with zero shared-library dependencies)

---

## 1. Prerequisites

### Build Host
- **Rust toolchain `>= 1.88`** (latest stable via `rustup` recommended; required by the external `raptorq` crate):
  ```sh
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  rustc --version   # verify >= 1.88
  ```
- **No external C cross-compiler is required**: static `musl` Linux builds use Rust's bundled `rust-lld` linker directly.

### Target Runtime (Linux)
- Linux kernel with TUN device support (`/dev/net/tun`, `modprobe tun`)
- `iproute2` (`ip` command) for assigning TUN addresses and routes
- `iptables` (only required if enabling `tcp_offload=1` on the client or NAT/masquerading on the server)

---

## 2. Building from Source

### 2.1 Native Build (on x86_64 Linux, Raspberry Pi, or ARMv7 Linux)

Run directly on the target machine:

```sh
git clone <repository-url> MPF
cd MPF
cargo build --release
```

The binary is created at `target/release/mpf`.

### 2.2 Cross-Compilation (Recommended: Build All Platforms from macOS or x86_64 Linux)

Because MPF links statically against `musl` using `rust-lld`, you can cross-compile portable single-file binaries for all Linux targets from macOS or x86_64 Linux in seconds.

#### Step 1: Add Rust Targets

```sh
rustup target add \
  x86_64-unknown-linux-musl \
  armv7-unknown-linux-musleabihf \
  aarch64-unknown-linux-musl
```

#### Step 2: Build One Target or All Targets

Build a specific target:

```sh
# x86_64 Linux (static binary)
RUSTFLAGS="-C linker=rust-lld" cargo build --release --target x86_64-unknown-linux-musl

# Raspberry Pi 3/4/5 (64-bit OS) & ARM64 Linux (static binary)
RUSTFLAGS="-C linker=rust-lld" cargo build --release --target aarch64-unknown-linux-musl

# ARMv7 routers & Raspberry Pi 2/3 (32-bit OS, static binary)
RUSTFLAGS="-C linker=rust-lld" cargo build --release --target armv7-unknown-linux-musleabihf
```

Or build the full release bundle (all three Linux targets + SHA-256 checksums + license notices):

```sh
# With tests + S2c simulation bench gate:
sh scripts/build-release.sh

# Fast cross-build only (skip gate):
GATE=0 sh scripts/build-release.sh
```

Output binaries are placed in `dist/<version>-g<git>/`:
- `mpf-x86_64`
- `mpf-armv7`
- `mpf-aarch64`
- `VERSION`, `SHA256SUMS`, `LICENSE`, `THIRD_PARTY_NOTICES.md`

---

## 3. Platform-Specific Installation

### 3.1 Choosing the Right Binary

Check your target machine's architecture with `uname -m`:

| `uname -m` | Platform Example | Binary / Target |
|---|---|---|
| `x86_64` | Cloud VM, PC, x86 router | `mpf-x86_64` (`x86_64-unknown-linux-musl`) |
| `aarch64` | Raspberry Pi 3/4/5 (64-bit OS), ARM64 server | `mpf-aarch64` (`aarch64-unknown-linux-musl`) |
| `armv7l` | Raspberry Pi 2/3 (32-bit OS), 32-bit ARM router / OpenWrt | `mpf-armv7` (`armv7-unknown-linux-musleabihf`) |

> **Tip for Raspberry Pi**: Modern Raspberry Pi OS on Pi 3/4/5 defaults to 64-bit (`aarch64`), while legacy 32-bit images report `armv7l`. Because `mpf-armv7` and `mpf-aarch64` are statically linked with `musl`, they run across Debian, Raspberry Pi OS, Ubuntu, Alpine, and OpenWrt without glibc version mismatches.

### 3.2 Install Binary & Config (x86_64 Linux / Raspberry Pi)

1. **Install the binary**:
   ```sh
   sudo install -m 0755 mpf-<arch> /usr/local/bin/mpf
   mpf version
   ```

2. **Create configuration directory**:
   ```sh
   sudo mkdir -p /etc/mpf
   ```

   On the **server**:
   ```sh
   sudo cp conf/server.example.conf /etc/mpf/server.conf
   mpf check-config /etc/mpf/server.conf
   ```

   On the **client** (edit `peer=` to your server's IP and `link=` to your uplink interface names from `ip -br link`):
   ```sh
   sudo cp conf/client.example.conf /etc/mpf/client.conf
   sudo nano /etc/mpf/client.conf
   mpf check-config /etc/mpf/client.conf
   ```

   > **Quick-Start Default Key**: If you do not specify `key=`, MPF uses the built-in default `plain:mpf` so client and server connect immediately with zero extra setup. For any internet-facing deployment, generate a random 128-bit key with `openssl rand -hex 16` and put `key=<32-hex-chars>` in both `server.conf` and `client.conf`.

3. **Verify `/dev/net/tun` is available**:
   ```sh
   ls -l /dev/net/tun || sudo modprobe tun
   ```

### 3.3 Quick Start: Bringing Up the Aggregated Link

#### On the Server (`x86_64` or `aarch64`)

1. Allow UDP port `9494` through your firewall / cloud security group.
2. Start MPF:
   ```sh
   sudo mpf run --config /etc/mpf/server.conf
   ```
3. In another terminal, assign the TUN address and (optionally) enable IP forwarding + NAT so aggregated clients can reach downstream networks:
   ```sh
   sudo ip addr add 10.99.0.1/30 dev mpf0
   sudo sysctl -w net.ipv4.ip_forward=1
   # Replace eth0 with the server's public egress interface:
   sudo iptables -t nat -A POSTROUTING -s 10.99.0.0/30 -o eth0 -j MASQUERADE
   ```

#### On the Client (Raspberry Pi, ARMv7 router, or Linux host)

1. Start MPF:
   ```sh
   sudo mpf run --config /etc/mpf/client.conf
   ```
2. Assign the client TUN address and test connectivity:
   ```sh
   sudo ip addr add 10.99.0.2/30 dev mpf0
   ping -c 4 10.99.0.1
   ```
3. To route a target subnet (or LAN traffic) over the aggregated link:
   ```sh
   # Example: route 198.51.100.0/24 over mpf0
   sudo ip route add 198.51.100.0/24 dev mpf0
   ```

#### Multi-Uplink Policy Routing Note

When using multiple uplinks (`link=eth0`, `link=wlan0`, `link=usb0`), each interface should have its own source-based routing table so packets bound to an interface's IP exit through that interface's gateway (even if the system default route changes). On Linux:

```sh
# Example for a secondary uplink wlan0 (IP 192.168.2.10, gateway 192.168.2.1):
sudo ip route add default via 192.168.2.1 dev wlan0 table 102
sudo ip rule add from 192.168.2.10/32 table 102
```

### 3.4 Installing as a `systemd` Service (Raspberry Pi / Ubuntu / Debian)

Copy the unit file from `deploy/`:

```sh
# On the server:
sudo cp deploy/mpf-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mpf-server
sudo journalctl -u mpf-server -f

# On the client:
sudo cp deploy/mpf-client.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mpf-client
sudo journalctl -u mpf-client -f
```

Uncomment the `ExecStartPost=` line in the service file if you want `systemd` to configure the `mpf0` IP address automatically on start.

### 3.5 Installing on ARMv7 / OpenWrt Routers

1. Ensure the TUN kernel module is installed:
   ```sh
   opkg update && opkg install kmod-tun
   ```
2. Copy the static `mpf-armv7` binary to `/usr/bin/mpf` and make it executable:
   ```sh
   chmod +x /usr/bin/mpf
   /usr/bin/mpf version
   ```
3. Place your configuration at `/etc/mpf/client.conf` and start via `/etc/rc.local` or a procd init script:
   ```sh
   /usr/bin/mpf run --config /etc/mpf/client.conf >/var/log/mpf.log 2>&1 &
   ```
4. If enabling `tcp_offload=1` on a router without `iptables-mod-extra` (`addrtype` match), add `tcp_offload_addrtype=0` to `/etc/mpf/client.conf`.

---

## 4. Verifying Performance & Running Diagnostics

### Single-Thread Codec Benchmark (Run on Raspberry Pi / ARMv7 / x86_64)

Verify RaptorQ encode/decode throughput on your target CPU:

```sh
mpf codec-bench
```

### Built-In Simulation Bench (macOS or Linux, No Root Needed)

Run the built-in multi-link impairment benchmark in userspace:

```sh
# Release gate scenario (40 Mbps, 300 ms RTT, 1% downlink loss):
cargo run --release -- bench --scenario S2c_single_300rtt --no-out

# Quick full-suite check:
cargo run --release -- bench --quick --no-out
```
