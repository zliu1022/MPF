<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/mpf-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/mpf-logo-light.svg">
    <img alt="MPF — Multi-Path FEC for Every Router" src="assets/mpf-logo-light.svg" width="480">
  </picture>
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

# MPF — 多链路并发与合并传输（Multi-Path FEC）

**MPF** 是一款基于 Rust 编写的轻量级**多链路并发与合并传输**工具，支持前向纠错（FEC）。它可以将多条独立的上行链路（如以太网、Wi-Fi、4G/5G 蜂窝网卡等）并发合并为一条低延迟的三层虚拟网卡链路（TUN），内置 RaptorQ 冗余纠错、选择性重传（ARQ）、单链路 BBR 风格速率控制、可选的 TCP 卸载（流式模式）以及 QUIC 回退机制。

- **纯 MIT 原创源码**：仓库内全部源码均为原创 MIT 许可 Rust 代码；外部依赖（`raptorq`、`libc`）通过 Cargo 从 crates.io 链接，不夹带任何第三方源码。
- **单文件快速部署**：Linux 版本静态链接 `musl`，单二进制拷贝即运行，默认内置测试密钥（`plain:mpf`）方便首次联调。

---

## 核心特性

- **双平面流量分类**：交互类低延迟流量（ICMP、DNS、TCP SYN/FIN/RST、小包 UDP、DSCP EF/CS6+）走双路并发冗余的 `DIRECT` 平面；大吞吐数据流走带精确控速的 `BULK` 平面，结合 RaptorQ 前向纠错与 SACK 驱动的选择性重传，兼顾低延迟与带宽合并。
- **单链路 BBR 风格速率控制**：每条上行链路独立进行 BDP 带宽估算与队列时延控制，按链路实际承载能力动态分配并发流量；面对持续随机丢包由 FEC/ARQ 直接修复，吞吐不坍塌，空闲恢复迅速。
- **可选 TCP 卸载加速**：开启 `tcp_offload=1`（`tcp_offload_mode=stream`）后，可在高延迟、高丢包链路下将局域网 TCP 流直接承载在合并数据帧中传输，并自动维护清理 `iptables` 规则；同时支持可选的 QUIC 回退（`quic_fallback=1`）。
- **极简依赖**：仅依赖 2 个运行时 crate（`raptorq 2.0` 与 `libc 0.2`），零传递依赖。
- **内置仿真基准**：自带可复现的用户态多链路仿真压测（`mpf bench`），无需 root 权限或 TUN 设备。

---

## 支持平台

| 平台 | Rust 目标三元组 | 说明 |
|---|---|---|
| **x86_64 Linux**（服务器、PC、x86 软路由） | `x86_64-unknown-linux-musl` | 完整多链路合并（客户端 / 服务端）、压测 |
| **树莓派 3 / 4 / 5 / Zero 2 W（64 位系统）** 及 ARM64 Linux | `aarch64-unknown-linux-musl` | 完整多链路合并（客户端 / 服务端）、压测 |
| **ARMv7 Linux / OpenWrt 路由器** 及 **树莓派 2 / 3（32 位系统）** | `armv7-unknown-linux-musleabihf` | 完整多链路合并（客户端 / 服务端）、压测 |
| **macOS**（Apple Silicon / Intel） | 本机目标 | 单元测试、`mpf bench`、`mpf codec-bench`、交叉编译 |

所有 Linux 发行二进制均通过 `rust-lld` 静态链接 `musl`，无需依赖系统 glibc 版本，只要系统支持 `/dev/net/tun` 即可直接运行。

---

## 快速上手

### 1. 编译（本机编译或交叉编译）

需要 **Rust >= 1.88**（推荐通过 `rustup` 安装最新稳定版）。

```sh
# 在 Linux（x86_64、树莓派或 ARMv7）本机编译：
cargo build --release

# 在 macOS 或 x86_64 Linux 上交叉编译全平台静态二进制：
rustup target add x86_64-unknown-linux-musl armv7-unknown-linux-musleabihf aarch64-unknown-linux-musl
GATE=0 sh scripts/build-release.sh
```

更多关于 `x86_64`、树莓派、ARMv7 OpenWrt 路由配置及 `systemd` 服务部署的细节，请参阅 [docs/install.md](docs/install.md)。

### 2. 最简服务端配置

复制 `conf/server.example.conf`（或新建 `/etc/mpf/server.conf`）：

```ini
role=server
listen=0.0.0.0:9494
tun_name=mpf0
```

在服务端启动（Linux，需 root 或 `CAP_NET_ADMIN` 权限）：

```sh
sudo mpf run --config /etc/mpf/server.conf
sudo ip addr add 10.99.0.1/30 dev mpf0
```

### 3. 最简客户端配置

复制 `conf/client.example.conf`（或新建 `/etc/mpf/client.conf`），将 `peer=` 改为服务端地址，将 `link=` 改为需要并发合并的上行网卡名称：

```ini
role=client
peer=203.0.113.10:9494
link=eth0
link=wlan0
tun_name=mpf0
```

在客户端启动并测试连通性：

```sh
sudo mpf run --config /etc/mpf/client.conf
sudo ip addr add 10.99.0.2/30 dev mpf0
ping -c 4 10.99.0.1
```

### 配置与预共享密钥

- **配置加载顺序**：内置默认值（`conf/default.conf`）→ `--config FILE`（可多次指定，后加载文件中的 `link=` 会替换先前文件的网卡组）→ 命令行参数覆盖（如 `--flush-ms=4`）。
- **启动前校验配置**：`mpf check-config /etc/mpf/client.conf`（返回码 `0` 表示合法，`2` 表示有误）。
- **预共享密钥（`key=`）**：MPF 使用 64 位 SipHash-2-4 MAC 对每个数据帧做完整性认证。为方便首次测试，省略 `key=` 时默认使用 `plain:mpf`。**部署到公网环境前，请务必生成随机 128 位密钥并配置到两端**：
  ```sh
  openssl rand -hex 16
  # 写入两端 server.conf 与 client.conf：
  # key=<32位十六进制字符>
  ```
- **安全说明**：MPF 仅使用 SipHash-2-4 进行帧认证，**不对载荷进行加密**。如业务需要传输机密性，请在合并链路之上使用应用层加密（如 TLS、SSH 等）。

---

## 测试、基准与真实内核实验

```sh
# 单元测试
cargo test

# RaptorQ 单线程编解码微基准
cargo run --release -- codec-bench

# 用户态多链路仿真压测（无需 root 或 TUN）
cargo run --release -- bench --scenario S2c_single_300rtt --no-out
cargo run --release -- bench --quick --no-out
```

---

## 文档导航

- [docs/install.md](docs/install.md)：本机编译、交叉编译、路由配置、`systemd` 与 OpenWrt 部署指南（英文）。
- [docs/data-plane-spec.md](docs/data-plane-spec.md)：v3 线协议与数据面规范（英文）。
- [conf/default.conf](conf/default.conf)：全部配置项与默认值参考。
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)：第三方依赖许可证、静态运行时声明、专利及商标免责声明。

---

## 许可证与依赖

- **MPF** 源码采用 **[MIT License](LICENSE)** 开源。
- 外部依赖通过 Cargo 从 crates.io 链接（不内嵌于本仓库）：
  - [`raptorq` 2.0](https://github.com/cberner/raptorq)（Christopher Berner）— **[Apache-2.0](licenses/APACHE-2.0.txt)**
  - [`libc` 0.2](https://github.com/rust-lang/libc) — **MIT OR Apache-2.0**
- 静态二进制运行时组件（`musl`、Rust `std`）及第三方商标免责声明详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

### 专利声明

MPF v0.1 通过外部 `raptorq` crate 使用 RaptorQ（IETF RFC 6330）进行前向纠错。与 RFC 6330 相关的第三方知识产权与专利披露登记在 [IETF IPR 数据库](https://datatracker.ietf.org/ipr/) 中。MIT 与 Apache-2.0 许可证均不授予第三方专利许可，使用者及分发者需自行评估其使用场景及所在司法辖区的专利合规要求。
