# 上游依赖补丁

`third_party/` 下每个目录都是「上游模块的某个版本 + 本目录中的补丁」。根模块通过 `go.mod` 的 `replace` 使用这些目录。`scripts/forks.sh verify` 从 Go 模块代理下载 `forks.txt` 中记录的上游版本，删去 `omitted.txt` 列出的文件，按 `series` 顺序应用补丁，再与 `third_party/` 逐字节比较。CI 的 `patches` 任务运行同一检查。

| 目录 | 上游模块 | 基线版本 | 补丁 | 未收录的上游文件 |
|---|---|---|---|---|
| `connect-ip-go` | `github.com/Diniboy1123/connect-ip-go` | `v0.0.0-20260613064811-66cba32d7d33` | 1 | 4 |
| `gvisor` | `gvisor.dev/gvisor` | `v0.0.0-20261117040555-0303b2605d5e` | 9 | 0 |
| `quic-go` | `github.com/quic-go/quic-go` | `v0.66.0` | 3 | 106（仓库元数据、示例、fuzz、互通和集成测试） |
| `tailscale` | `tailscale.com` | `v1.106.4` | 10 | 0 |
| `usque` | `github.com/Diniboy1123/usque` | `v1.5.0` | 5 | 0 |
| `wireguard` | `golang.zx2c4.com/wireguard` | `v0.0.0-20261024220952-b3bc704ef0ee` | 2 | 0 |

补丁按目录（即 Go 包）拆分，文件名为目录路径，`root.patch` 对应模块根目录。主要内容如下。

- **gvisor**：`pkg_tcpip_transport_tcp` 是最大的一组，包含 BBR 三档、Brutal、RACK/SACK 交付采样、尾部副本、按设备的丢包估计与拥塞对照、发包与缓冲设置及其测试；`network_*` 和 `ipfragment` 负责出口侧分片重组；`buffer`、`stack` 减少数据路径拷贝，`stack` 还让链路侧 GRO 已校验的合并包保留校验状态；`adapters_gonet` 暴露 TCP 指标和每连接拥塞控制。
- **tailscale**：`tsnet` 增加出口 TCP / UDP / DNS 处理入口（`Exit*` 字段）和测试；`wgengine_netstack`、`net_tstun` 实现出口报文接管和零拷贝注入；`magicsock`、`net_batching`、`netstack_gro` 是发包和 GSO 优化，其中 `net_batching` 用直接系统调用收发 UDP 批次，避免唤醒 Go 监控线程；`net_dns_resolver` 提供 PeerAPI DNS 转发钩子；`feature_conn25` 只调整上游测试，使其适应出口注入队列深度 32（上游为 1）。
- **usque**：`bridge` 是进程内 WARP 后端，`bridge_destination` 是公网目的地址策略，`api` 调整 MASQUE 隧道维护，并把已就绪的入站数据报成批写入 WARP 侧栈。
- **quic-go**：DATAGRAM 接收队列接管载荷，两级接收队列深度可由 `QUIC_GO_DATAGRAM_RECEIVE_QUEUE` 设置，HTTP/3 流可一次取出已排队的多个数据报，可选的 HTTP/3 环形队列，以及 `RequestStream.SendRequestHeaderIgnoringExtendedConnectSetting`。v0.66 起 HTTP/3 客户端要求服务端在 SETTINGS 中声明 Extended CONNECT，WARP 不声明，usque 经 connect-ip-go 的 `ignoreExtendedConnect` 走这个方法。`internal_handshake` 让没有 AVX2 的 x86 CPU 使用 `tailscale/wireguard-go` 的 SSSE3 ChaCha20-Poly1305 汇编；CPU 没有 AES-NI 时 QUIC 会协商这个套件，而 x/crypto 自 v0.52 起只保留 AVX2 汇编。
- **wireguard**：`tun_netstack` 的转发、队列容量和批量写入的 TCP GRO，`device` 的发包批处理。
- **connect-ip-go**：CONNECT-IP 连接的数据报收发路径，以及成批读取已就绪数据报的 `ReadPacketSlices`。

## 修改依赖

1. 直接编辑 `third_party/<目录>` 中的源码并提交测试。
2. 运行 `scripts/forks.sh regen <目录>` 重新生成该目录的补丁，与源码改动一起提交。
3. `scripts/forks.sh verify` 应全部显示 `matches`。

## 升级上游

```bash
scripts/forks.sh rebase quic-go v0.66.0
```

脚本把旧基线和新版本依次提交到 `.rebase/<目录>-<版本>` 的临时 Git 仓库，再用三方合并应用每个补丁。能自动合并的文件直接更新，冲突以标准冲突标记留在文件中，`git -C .rebase/... status` 中显示为 `UU`。解决冲突并通过测试后，用该目录中 `git ls-files -co --exclude-standard` 列出的文件替换 `third_party/<目录>`（上游被 `.gitignore` 匹配的文件也已提交在临时仓库中，需要 `git add -f`）。`omitted.txt` 不为空的目录，新版本在未收录目录中新增的文件不要复制，`regen` 会把它们记入 `omitted.txt`。然后更新 `forks.txt` 中的版本，运行 `regen` 和 `verify`，并同步根 `go.mod` 与各 fork `go.mod` 的 `require` 版本。

2026-12-11 用此流程升级了全部 fork：tailscale v1.100.0→v1.106.4（10 个文件冲突）、gvisor 20260224→20261117（tailscale v1.106.4 锁定的版本，10 个文件冲突）、quic-go v0.59.0→v0.66.0（6 个）、connect-ip-go 20251011→20260613（4 个）、wireguard 20250521→20261024（无冲突）。usque 上游最新仍为 v1.5.0。新 tailscale 与 gvisor 需要 Go 1.27.4。
