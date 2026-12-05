# fecraw 改动记录

## Erasure-aware protocol v2

完整设计、Stage 1–4 实网结果、RLNC/WindowRate/tail protection 与 pacing 演进记录见：

- `docs/ERASURE-AWARE-V2.md`
- PR #1: `feat/erasure-aware-fec-v2`

主要变化：

- protocol-v2 outer sequence + cumulative ACK feedback
- directional physical-loss / RTT / delivery-rate telemetry
- erasure-floor adaptive RS
- sliding-window GF(256) RLNC + fragmentation/reassembly
- RLNC WindowRate 与 producer-drain tail protection
- 非阻塞 RTT-scale pacing
- small-packet fast path 与 wrap-safe 1024-packet replay window
- AES-256-GCM / ChaCha20-Poly1305
- x86_64 / ARM64 tests and builds

## 2026-12 source audit fixes

- FEC event loop 与 process signal watcher 统一到 libev default loop；SIGINT/SIGTERM 可正常退出。
- raw API 新增幂等 cleanup，正常退出清除本进程创建的 iptables 规则。
- 修复 bridge shared socketpair 被 conv timeout 关闭、connection UAF、客户端 bridge conv 空闲淘汰后崩溃，并拒绝 bridge 模式第二客户端抢占。
- TOML 字段完整接线，`--config` 后续 CLI 可覆盖；非法 enum/boolean 立即报错。
- 默认 cipher 与模板统一为 AES-256-GCM；ARM64 用 HWCAP_AES 检测 crypto extension。
- 修复长 password 的 `my_init_keys` 栈越界。
- AEAD EVP context 改为 thread-local 复用，nonce 改为随机 epoch prefix + monotonic counter。
- AEAD 模式跳过重复的 UDPspeeder CRC/obscure/XOR inner transform，同时保留 protocol-v2 telemetry/pacing。
- Release artifact 路径与运行所需安装文件打包修正。
- TUI 更新到当前 cipher/FEC/pacing 配置并正确转义 TOML string。
- 移除已合入的 `patches/bridge-fix` 快照和不参与构建的完整 `ref/NRUP` 源码镜像；保留上游链接/attribution。

## 仓库布局

`ref/udp2raw`、`ref/UDPspeeder`、`ref/tinyfecVPN` 是**受版本控制的 vendored 构建依赖**，不是被 `.gitignore` 排除的外部目录。

udp2raw 以 `libudp2raw_raw.so` 独立构建，通过 shared-library boundary 与 UDPspeeder 的同名全局符号隔离。
