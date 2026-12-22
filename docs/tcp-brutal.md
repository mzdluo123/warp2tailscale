# Tailscale 对端的 TCP Brutal 验收

在出口的 gVisor 发送端配置 `congestion.type: brutal`，并按[实际线路带宽](../README.md#按实际线路带宽配置-brutal)设置服务器上行和设备下行。速率按稳定节点 ID 共享。同一台设备打开多个网站或同时使用 IPv4 和 IPv6 时，共用一个组时钟；单条活跃流可以使用整个组的预算。下文历史测试只设置有效载荷目标 `congestion.brutal.target_mbps_per_peer`，未开启线路限制。配置变更通过重启出口生效。

## 本地跨太平洋链路模拟

测试使用原版 Linux Tailscale 1.96.4、实际的 `cmd/exitnode`、本地协调服务、隔离的 Linux HTTP 源站和模拟 WARP CONNECT-IP 网关。客户端、转发路由器与源站位于独立网络命名空间。对两个方向的外层 UDP 报文分别注入相同的单向延迟、1 Gbit/s 限速和指定比例的独立随机丢包。软硬件分段在路由器抽样之前完成。公网线路的抖动、突发丢包和分时拥塞需要单独测量。

150 和 180 ms RTT 用于代表中国大陆至美国西海岸的长距离连接。运营商公布的洛杉矶到上海、北京、广州 Ping 延迟分别为 132、151、158 ms。1% 和 5% 是本实验选择的有损与压力参数。所有表格中的吞吐均来自本地模拟。[Dataplugs 洛杉矶 Looking Glass](https://www.dataplugs.com/en/company/looking-glass/?location=la)

测试确认直连 UDP、出口路由和 IPv4/IPv6 源站响应。WARP 模式还验证 MASQUE 已建立；DERP 下载方向限制在 64 kbit/s。各流预热完成后，每 10 秒统计客户端读到的 HTTP 正文字节。CPU 是出口进程的多线程合计，100% 对应一个逻辑 CPU。测试机为 i9-14900HX、WSL2 Linux、Go 1.27.4。GOMAXPROCS 和每连接缓冲是实验配置的一部分。

在 150 ms / 0.5% 验收中，使用示例配置，将以下字段合并进对应段落，另有 96 条并发下载连接。这里的 500 Mbps 是整台对端设备的目标。

```yaml
runtime:
  max_procs: 6
congestion:
  type: brutal
  brutal:
    server_upload_mbps: 0  # historical runs used no line limits
    client_download_mbps: 0
    target_mbps_per_peer: 500
    cwnd_gain: 2.0
tcp:
  receive_buffer_bytes: 262144
  client_send_buffer_bytes: 1048576
```

| 出口 | RTT ms | 每方向丢包 % | 目标 Mbps | 并发流 | Go 并行度 | 种子 | 秒 | 平均 Mbps | 10 秒窗口 Mbps | 出口 CPU | RTT P95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| WARP | 150 | 0.5 | 500 | 96 | 6 | 59 | 60 | 501.93 | 500.85–502.47 | 149.6% | 151.0 |
| WARP | 150 | 0.5 | 500 | 96 | 1 | 59 | 60 | 144.24 | 61.24–238.36 | 48.0% | 171.0 |
| WARP | 180 | 1 | 520 | 96 | 6 | 49 | 120 | 521.16 | 519.83–522.68 | 161.9% | 182.0 |
| direct | 180 | 1 | 520 | 96 | 6 | 53 | 60 | 521.68 | 521.45–521.92 | 83.8% | 183.0 |
| WARP | 180 | 5 | 560 | 384 | 8 | 53 | 120 | 521.52 | 517.91–523.86 | 207.8% | 183.0 |

发送缓冲为每条客户端方向 TCP 配置的上限。CPU ms/MiB 按出口 CPU 时间除以客户端同期收到的正文计算。

| 场景 | 发送 / 接收缓冲 | 峰值 RSS MiB | CPU ms/MiB |
|---|---|---:|---:|
| WARP / 150 ms / 0.5% / 并行度 6 | 1 MiB / 256 KiB | 411.2 | 25.0 |
| WARP / 150 ms / 0.5% / 并行度 1 | 1 MiB / 256 KiB | 967.2 | 27.9 |
| WARP / 180 ms / 1% / 并行度 6 | 1 MiB / 256 KiB | 473.3 | 26.1 |
| direct / 180 ms / 1% / 并行度 6 | 1 MiB / 256 KiB | 251.1 | 13.5 |
| WARP / 180 ms / 5% / 并行度 8 | 256 KiB / 128 KiB | 577.3 | 33.4 |

在 180 ms RTT、无注入丢包、100 Mbps 组目标、种子 57 的 30 秒测试中，1、4、32、384 条流分别收到 **99.57、100.85、100.22、99.85 Mbps**，每条流都有进展。单流和四流测试分别使用 16 MiB 和 8 MiB 发送缓冲，32 流和 384 流分别使用 1 MiB 和 128 KiB。

另一次固定 CPU 12 且设为单核运行的对照未通过 500 Mbps 门槛，96 条连接中有 93 条在测量窗口内收到正文。上述多核成绩不能作为单核部署的性能保证。

在同种子、相同 96 流和 180 ms / 1% 链路上，未设置速率上限的 BBR 在 30 秒窗口交付 767.02 Mbps，出口 CPU 为 469.4%，负载 RTT P95 为 330 ms。Brutal 使用显式目标速率。选择配置时可以一起比较接收端吞吐、负载 RTT 与 CPU。

## 分组、恢复和回退

- 独立 Linux 7.0.0-14 虚拟机加载固定提交的上游模块。对 loopback TCP socket 设置 100 Mbps 和同一组 ID，预热 2 秒后测量 10 秒，单流得到 100.06 Mbps，四流合计得到 99.95 Mbps。gVisor 的确定性测试另外覆盖上游 50 包样本门槛、80% 确认率下限、1 ms RTT 下限、窗口增益、样本过期、组预约退款与最后一个成员退出。[上游 TCP Brutal v2.0.1](https://github.com/HyNetworks/tcp-brutal/tree/d2397ff8bca04a29fd2de01cf7d2d4b825224de8)
- 三台 tsnet 设备的测试中，A 的 IPv4 短流结束后，IPv6 长流继续使用共享预算；B 同时使用独立预算。测试检查设备组、成员数、完整字节数和完成时间。另有包级测试丢弃首个发送窗口，等待 RTO 重传及接收方通告零窗口，然后恢复读取并逐字节核对载荷。带发送积压的 TCP 半关闭分别覆盖 Brutal 和 BBR。
- 对一条保持打开的 HTTP/TCP 连接，先从直连发送请求，再临时阻断对端 UDP，经过 DERP 完成第二次请求，恢复 UDP 后在同一源端口完成第三次请求。发送组保持同一节点 ID。
- 回退演练保留节点状态目录和客户端的出口选择，将 YAML 改为 `type: bbr` 和 `bbr.profile: standard` 后重启。客户端成功收到源站正文，新连接的 gVisor 诊断报告 `cc=bbr`。

## 发送批次与 CPU 占用

限速发送时，每个批次都要经历一次定时器唤醒、WireGuard 处理和发送系统调用，批次越小，每 MiB 的 CPU 越高。每批最多为 4 ms 的数据量，且不超过 32 个 MSS；速率高到 1 ms 就超过 32 个 MSS 时，按 1 ms 计算。同一设备的发送时钟已排到 8 ms 以后时，新预约的批次缩回 1 ms，避免多条下载连接拖慢小请求。

2026-12-22 在 i9-14900HX、WSL2 上测量，屏蔽 AVX2 和 BMI2，出口进程固定在一个逻辑 CPU、Go 并行度为 1，`client_download_mbps: 80`、`server_upload_mbps: 1000`，RACK 开启。外层 UDP 双向注入相同的延迟和丢包，每格为三轮均值。对照为固定 1 ms 批次。小包 RTT 由同一设备上的另一条连接每 20 ms 收发 600 字节测得，取各轮中位数的均值。

| 下载流 | RTT ms | 每方向丢包 % | 正文 Mbps（1 ms → 新批次） | 出口 CPU ms/MiB（1 ms → 新批次） | 小包 RTT ms（1 ms → 新批次） |
|---:|---:|---:|---:|---:|---:|
| 1 | 80 | 0 | 71.1 → 71.1 | 10.00 → 6.11 | 81.4 → 82.5 |
| 1 | 180 | 5 | 30.7 → 31.2 | 13.01 → 9.02 | 180.5 → 181.0 |
| 8 | 80 | 0 | 71.2 → 71.2 | 9.99 → 8.06 | 92.7 → 103.3 |
| 32 | 80 | 0 | 71.2 → 71.3 | 10.09 → 9.73 | 109.6 → 109.5 |

不设 8 ms 限制、始终使用 4 ms 批次时，32 条流的小包 RTT 升至 191–198 ms。8 条流时，新批次的线程上下文切换从每秒约 2300 次增至 5700 次，在切换开销较高的虚拟机上，多流的收益可能更小。测试未覆盖老款 CPU 实机和公网线路。

### 合并多条流的发送

同一设备的各条流原先各自唤醒、各自发送。现在发送时刻向下对齐到 4 ms 的格子，同一格内的批次由一次唤醒发出，TUN 读取端等它们都入队后再一起加密，可以合并为一次 UDP GSO 发送。对齐只会提前发送，不增加等待。目标速率较高时格子缩为 2 ms 或 1 ms，每格约 48 KiB 以内；1 ms 已超过 48 KiB 时按 1 ms。

UDP 的 `recvmmsg` 和 `sendmmsg` 改为直接系统调用。进程在两批之间会空闲，此时一次普通系统调用会唤醒 Go 运行时的监控线程，使它每 20 µs 轮询一次，在单个慢核心上的开销超过加密。套接字是非阻塞的，直接调用不会使线程睡眠。

### 与内核出口的实机对比

2026-12-22 在 1 个 vCPU 的 Xeon E5-2697 v2（无 AVX2，PTI 和 MDS 缓解开启，Linux 6.1）上测量。客户端是另一台 Linux 主机上的官方 Tailscale，直连 RTT 约 190 ms，两种出口都限速 80 Mbps，下载同一公网文件。每轮预热 5 秒、测量 10 秒，用户态和内核态交替进行。CPU 取整机忙碌时间除以客户端收到的正文，包含软中断和内核线程；只看进程 CPU 会低估内核出口。

| 接入方式 | 下载流 | 轮数 | 用户态 ms/MiB | 内核态 ms/MiB | 用户态 Mbps | 内核态 Mbps |
|---|---:|---:|---:|---:|---:|---:|
| exit node | 1 | 4 | 19.9 | 26.3 | 65.0 | 67.9 |
| exit node | 8 | 4 | 25.1 | 33.2 | 80.2 | 79.7 |
| 代理 `:1080` | 1 | 2 | 19.2 | 24.2 | 67.8 | 68.5 |
| 代理 `:1080` | 8 | 2 | 23.8 | 31.1 | 79.8 | 79.8 |

同一主机和线路上，v0.2.1 用户态经代理下载为 37.5（单流）和 43.0（8 流）ms/MiB。内核出口开启 io_uring、NAT 和全锥形 NAT，使用 tcp-brutal 模块。只测了下载方向和 80 Mbps，未测上传、更高速率和 WARP 出口。

## 复测

从仓库根目录构建，提供含原版 `tailscale` 和 `tailscaled` 的目录。脚本在新命名空间内设置路由、TUN 和 netem，需要 Linux、sudo、iproute2、ethtool、OpenSSL、curl、ping 和 Python 3。下面的 CPU 范围适用于测试机，可换为本机可用 CPU。

```sh
bash scripts/test-mvp.sh local
go test -race -count=1 -run 'Test(Brutal|ExitBrutal|ExitTCPDrains)' \
  ./cmd/exitnode gvisor.dev/gvisor/pkg/tcpip/transport/tcp tailscale.com/tsnet

bench=$(mktemp -d)
go test -tags exitbench -c -o "$bench/control" tailscale.com/tsnet
CGO_ENABLED=0 go build -o "$bench/w2-exit" ./cmd/exitnode
go build -tags exitbench -o "$bench/w2-peer" ./scripts/warpbench

W2_WARP_BIN_DIR="$bench" W2_EGRESS=warp W2_MAX_PROCS=8 \
W2_ONE_WAY_MS=90 W2_LOSS_PERCENT=5 W2_BRUTAL_MBPS=560 \
W2_MIN_MBPS=500 W2_RECEIVE_BYTES=131072 \
scripts/bench-tailscale-download.sh "$bench/control" /path/to/tailscale-bin \
  2-15 262144 384 53 120
```

最后五个位置参数依次是出口 CPU 范围、每流 Tailscale 发送缓冲字节数、并发连接数、下载方向随机种子和测量秒数。反向种子加一。脚本在出现 HTTP 错误、流无进展、整段停顿或平均有效吞吐低于 `W2_MIN_MBPS` 时返回失败。用 `W2_EGRESS=direct` 可测宿主机 TCP 出站，省略 `W2_BRUTAL_MBPS` 可测原有 BBR。

## 长 RTT 单流的选择性确认

direct 出口，Brutal 目标 120 Mbit/s，RACK 开启，使用 16 MiB 发送缓冲、4 MiB 接收缓冲和两个逻辑 CPU。以下均为单条 HTTP 连接预热 18 秒后测量 40 秒的有效吞吐。模拟器设置 `W2_ONE_WAY_MS=190 W2_DOWN_LOSS_PERCENT=9.4 W2_UP_LOSS_PERCENT=2.3`。同一种子的各版本依次运行，三组实验使用不同的 CPU 对。随机种子控制 netem 的抽样，系统调度仍会影响结果。

| SACK 区间上限 | RACK 对 Brutal 的丢失计数 | 种子 49 | 种子 53 | 种子 57 |
|---:|---|---:|---:|---:|
| 100 | 整个聚合段 | 22.81 | 22.98 | 29.73 |
| 100 | 仅未确认字节折算 MSS | 27.72 | 27.95 | 19.73 |
| 512 | 整个聚合段 | 37.57 | 33.95 | 41.17 |
| 512 | 仅未确认字节折算 MSS | 23.64 | 22.79 | 23.59 |

单独将容量增至 512 后，接收端重复 TCP 载荷占比分别从 67.2%、70.4%、67.8% 降至 35.9%、31.7%、23.5%。本次选择容量调整。Brutal 的逐流诊断日志按客户端端口提供累计 RACK 判丢标记次数、收到 DSACK 的 ACK 次数和重传超时次数。

### 高丢包双栈出口

有两条独立 IPv4 / IPv6 路径的出口，可以在 exitnode 进程环境中设置以下选项。默认沿用 Tailscale 的单路径选择。

- `W2_BIND_IPV6` 指定出口主机已经配置的 IPv6 单播源地址。IPv6 UDP 套接字绑定这个地址，由宿主机按源地址选择路由。这会影响该出口上的所有 IPv6 直连。
- `W2_REDUNDANT_PEER` 指定一个客户端的主 Tailscale IP。向这个客户端发送大包时，如果另一地址族的直连路径在最近一分钟响应过探测，就额外发一份相同的 WireGuard 密文。接收端沿用原版 Tailscale。两条路径都可用时，大流量下载的出口线速带宽开销可接近单发的两倍。

在长 RTT 链路上，同时检查客户端 ACK 的窗口缩放值、实际通告窗口、服务端发送缓冲和应用有效吞吐。以 380 ms RTT 为例，80 Mbit/s 对应约 3.8 MB 在途数据，乱序与补洞还会占用接收缓冲。512 个 SACK 区间描述不连续的字节范围，每个范围可包含许多段。DSACK 帮助 RACK 调整等待乱序的时间；TLP 用探测包恢复尾部丢包后的确认反馈。两者均保留标准的超时重传回退。

## 公网单流与 Windows 乱序恢复

在 s2 的原版 Tailscale IPv4 直连上，分别对照了 Brutal 速率补偿与发送批次。记录包含 Windows、Linux 的应用吞吐与 CPU，以及用 Windows 内外两层抓包核对的 SACK 区间、补洞耗时和 WireGuard 大包丢失。[实验结果与可复测数据](research/2026-12-03-tcp/README.md)

后续在 Windows 上逐序号关联了发送端判丢、重传与接收端 ACK。四轮固定端口的直连对照还量出了不同 UDP 端点上的丢失差异。选择速率或调整恢复算法前，可用报告中的方法同时核对正文吞吐和外层流量。[Windows 单流恢复与端口对照](research/2026-12-04-windows/README.md)
