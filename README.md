# fecraw

fecraw 将 tinyfecVPN/UDPspeeder 的 TUN + FEC 数据面与 udp2raw 的 fakeTCP/UDP/ICMP raw transport 合并为单进程工具，并在 protocol v2 分支加入物理丢包遥测、adaptive RS、sliding-window RLNC 与 erasure-aware pacing。

## 主要功能

- L3 TUN 点对点隧道
- fakeTCP / UDP / ICMP raw transport
- Reed-Solomon block FEC
- sliding-window GF(256) RLNC（`--fec-codec rlnc`）
- protocol-v2 outer sequence / ACK / RTT / delivery telemetry
- 基于 erasure floor 的 adaptive FEC
- 小包即时冗余与 wrap-safe 去重窗口
- RLNC producer-drain / tail protection
- 非阻塞 erasure-aware pacing
- AES-256-GCM、ChaCha20-Poly1305，以及 legacy udp2raw cipher
- TOML、CLI、TUI、systemd、x86_64 / ARM64 CI

当前 `feat/erasure-aware-fec-v2` 的 protocol v2 wire format 与 `master` 不兼容，两端必须运行同一版本。

## 架构

```
App <-> TUN <-> FEC/RLNC <-> protocol-v2 telemetry <-> socketpair
                                                    |
                                  libudp2raw_raw.so (separate raw thread)
                                                    |
                                AEAD -> fakeTCP/UDP/ICMP -> raw socket
```

udp2raw 编译为独立共享库 `build/libudp2raw_raw.so`，以 hidden visibility 隔离其与 UDPspeeder 的同名全局符号。

## 编译

依赖：

- Linux
- g++ / make
- OpenSSL development headers (`libssl-dev`)
- TUN 与 raw socket 支持

Ubuntu/Debian：

```bash
sudo apt-get install -y build-essential libssl-dev
make -j"$(nproc)"
make test
```

产物：

- `fecraw`
- `build/libudp2raw_raw.so`

## 安装

源码安装：

```bash
sudo bash scripts/install.sh
```

或：

```bash
sudo make install
sudo cp systemd/fecraw.service /etc/systemd/system/
sudo systemctl daemon-reload
```

## 快速启动

服务端：

```bash
sudo ./fecraw -s --listen 0.0.0.0:4096 --key "your_password"
```

客户端：

```bash
sudo ./fecraw -c --remote SERVER_IP:4096 --key "your_password"
```

默认使用 AES-256-GCM。若使用 `cipher=auto`，x86_64 根据 AES-NI、Linux ARM64 根据 `HWCAP_AES` 选择 AES-256-GCM 或 ChaCha20-Poly1305。

## TOML

生成模板：

```bash
fecraw --gen-config-server /etc/fecraw/fecraw.toml
fecraw --gen-config-client /etc/fecraw/fecraw.toml
```

示例：

```toml
[general]
mode = "client"
key = "change_me"

[network]
listen = "0.0.0.0:3333"
remote = "SERVER_IP:4096"
raw_mode = "faketcp"
cipher = "aes256gcm"       # aes256gcm/chacha20poly1305/auto/legacy modes
auth = "none"              # AEAD forces none

[vpn]
subnet = "10.22.22.0"
tun_dev = "tun0"
tun_mtu = 1380
mssfix = 1300
persist_tun = false
manual_set_tun = false

[fec]
codec = "rs"               # rs/rlnc/auto
mode = 0
fec = "20:10"
timeout = 8
mtu = 1250
rlnc_window = 64
adaptive = false
disable_fec = false
small_packet_threshold = 0
small_packet_redundancy = 2

[advanced]
seq_mode = 3
auto_iptables = true
keep_reconnect = true
log_level = 4
disable_anti_replay = false
disable_bpf = false
socket_buf_size = 1024
hb_mode = 1
hb_len = 1200
enable_pacing = false
max_bandwidth = 0
```

`--config FILE` 可以放在 CLI 参数前面，后续参数会覆盖配置文件值。例如：

```bash
sudo fecraw --config /etc/fecraw/fecraw.toml --log-level 5 --no-auto-rule
```

未知的 `raw_mode`、`cipher`、`auth` 等枚举值会直接报错，不再静默回退。

## 关键 CLI

```text
--fec-codec rs|rlnc|auto
--rlnc-window 4..256
--adaptive-fec
--small-pkt BYTES
--enable-pacing
--max-bandwidth BYTES_PER_SECOND
--auto-rule / --no-auto-rule
--keep-reconnect / --no-keep-reconnect
--disable-bpf
--disable-anti-replay
--persist-tun
--manual-set-tun
```

完整列表使用 `fecraw --help`。

## systemd

```bash
sudo systemctl start fecraw
sudo systemctl enable fecraw
journalctl -u fecraw -f
```

service 默认限制为 `CAP_NET_ADMIN` + `CAP_NET_RAW`，并启用基本 filesystem/address-family sandbox。

## 测试

`make test` 当前包含：

- protocol-v2 telemetry / loss model / pacing regression
- RLNC source recovery、fragment reassembly、WindowRate、tail protection
- small-packet duplicate、uint32 sequence wraparound、过旧包拒绝

CI 还运行 `scripts/test_features.sh` 做 CLI/config/linkage/release smoke checks，并在 ARM64 QEMU 容器执行 `make test && make`。

## 参考实现与许可证

vendored 构建依赖位于 `ref/udp2raw`、`ref/UDPspeeder`、`ref/tinyfecVPN`。Queqiao 与 NRUP 只作为算法/设计参考，不再把完整 NRUP 仓库打入源码发行包。详细 attribution 见 `THIRD_PARTY_NOTICES.md`。

Stage 1–4 的算法设计、实网结果与验证记录见 `docs/ERASURE-AWARE-V2.md`.
