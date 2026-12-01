# 单核出口的系统调用和队列

2026-11-21（新加坡时间）。s2 服务所有线程固定到一个逻辑 CPU，Go 并行度为 1，使用 x86-64-v4 构建。内层 BBR 的突发上限为 24 MSS、1 ms，单流速率由 BBR 估算。独立 Linux 客户端直连出口，禁用应用代理、取消限速。下载使用固定 CDN 地址的 15 MiB HTTPS Range，上传向受控 HTTPS 接收端发送测试数据并核对响应。全程使用自然链路。

## UDP 系统调用

Linux syscall tracepoint 按服务 PID 和 UDP socket 统计进入及返回。调用次数包括返回 EAGAIN 的非阻塞接收。每次成功调用的 UDP 数据报数按返回的消息数量、每条消息的实际字节数以及 UDP GSO/GRO 控制消息计算。分母为客户端交付的下载正文或服务器确认的上传正文。两轮区间如下，上传每轮 4 条连接各交付 8 MiB，下载每轮预热 7 秒后取约 8 秒。计数覆盖服务的全部流量。带探针的吞吐与无探针测试分开记录。

| 应用方向 | s2 套接字与调用 | 调用次数/MiB | 数据报/成功调用 |
|---|---|---:|---:|
| 下载，16 流 | WARP sendmsg | 796–802 | 1.00 |
| | WARP recvmmsg | 226–229 | 6.91–6.98 |
| | WireGuard sendmmsg | 450–495 | 1.88–2.04 |
| | WireGuard recvmmsg | 240–249 | 1.86–1.87 |
| 下载，24 流 | WARP sendmsg | 836–884 | 1.00 |
| | WARP recvmmsg | 241–248 | 6.99–7.13 |
| | WireGuard sendmmsg | 501–585 | 1.59–1.86 |
| | WireGuard recvmmsg | 256–265 | 1.87–1.89 |
| 上传，4 流 | WARP sendmsg | 1476–1492 | 1.00 |
| | WARP recvmmsg | 707–745 | 1.80–1.86 |
| | WireGuard sendmmsg | 520–547 | 1.00 |
| | WireGuard recvmmsg | 1188–1211 | 1.30–1.33 |

WireGuard 发送端实测使用 UDP GSO，包括一次由 9 个 1296 字节报文组成的提交。虚拟网卡的硬件 UDP 分段为 `off [fixed]`，Linux 可以软件分段。WARP 的 QUIC 套接字也使用了 UDP_SEGMENT 控制消息，但以上上传和下载窗口里每次发送均只有一个实际数据报。关闭 `runtime.udp_gso` 后，两个套接字的发送跟踪均未出现 UDP_SEGMENT。后续的 `sendmmsg` 试验保留每条消息独立的长度、目的地址和控制消息。[quic-go GSO 说明](https://quic-go.net/docs/quic/optimizations/) · [Linux sendmmsg](https://man7.org/linux/man-pages/man2/sendmmsg.2.html)

## 16 与 24 并发的额外工作

| 每交付 1 MiB | 16 流，两轮 | 24 流，两轮 |
|---|---:|---:|
| 带采样的服务 CPU 时间（ms） | 37.76、37.95 | 45.65、38.84 |
| 客户端侧 gVisor 收到的 TCP ACK | 358、380 | 416、391 |
| BBR pacing 定时器回调 | 280、292 | 374、307 |
| 客户端侧重传，折算 MSS | 0.033、5.916 | 0.218、0.232 |
| WARP 侧本机 TCP 发送重传，折算 MSS | 0、0 | 0、0.010 |
| HTTP/3 流接收队列满而丢弃的数据报 | 276、297 | 352、332 |
| 三个外层 UDP 套接字的接收丢包增量 | 0、0 | 0、0 |

ACK 按内层发送端逐流计数。四个约 8 秒窗口中，活跃连接的 ACK 数中位数按表内顺序分别为 4798、2576、1540、2487。连接在窗口内可能建立或关闭；单流中位数同时受存活时间影响。内层重传随并发数没有一致增长。24 流两轮的 ACK、pacing 唤醒及 HTTP/3 队列丢弃次数都高于 16 流。WARP 侧本机发送计数只观测本机发出的 TCP 重传，远端 CDN 对已丢下载数据的重发不在此计数内。

<details>
<summary>各窗口按连接统计的 ACK 数</summary>

每个数代表该窗口内一个有 ACK 的内层 TCP sender，按计数降序排列。

- 16a（16 个） 10003、8226、7979、6983、5991、5963、5846、5037、4558、3758、2858、2660、2335、1675、1334、629。
- 16b（28 个） 8401、7872、7776、6891、6736、5423、5275、4721、4523、4455、4169、3668、3600、2668、2484、2103、5、4、3、2、2、2、2、2、2、2、1、1。
- 24a（37 个） 6153、5584、5449、4808、4712、4567、4383、4310、4010、3919、3877、3764、3675、2994、2386、2128、2085、1552、1540、1088、788、217、207、25、13、10、9、9、8、5、4、3、3、3、2、2、1。
- 24b（29 个） 11069、9164、5772、4952、4611、4506、4153、3909、3875、3782、3716、3713、3243、2688、2487、2466、1883、1703、1689、720、713、11、8、5、5、5、4、2、2。

</details>

在 HTTP/3 流的接收者从空队列唤醒时，检查当时已就绪的 CONNECT-IP 数据报。以携带数据的 TCP 段为队首，16 流两轮平均有 21.3–22.1 个包就绪，队首同流连续序号的 TCP 段平均约 6 个。24 流平均有 22.0–24.0 个包就绪，连续段平均约 5 个。连续序号只表示候选，GRO 还需验证协议头、标志、长度和校验和。上传窗口的队首以 ACK 为主，携带数据的 TCP 段样本仅 27 和 41 次。

## 发送批处理与 WARP 接收 GRO 试验

发送试验先用原路径立即发送队首，再读取已就绪的队列长度；至少有两条后续消息时调用 Linux `sendmmsg`。不同长度的数据报各自保留 ECN 和 GSO 控制消息。一次只检查调用行为的采样中，WARP 套接字的 13,681 次 `sendmmsg` 成功提交了 92,083 个数据报，平均每次 6.73 个，最大 8 个。该次采样期间发生了换路，其下载速率不用于比较。

接收试验每次从 CONNECT-IP 读取最多 8 个已就绪的数据报，在注入 WARP 的 gVisor 栈前做 TCP GRO，批末立即 flush。发送、接收可以在同一试验进程内独立切换，服务 PID 和套接字保持不变。下表列出同一个客户端 IPv4 直连端点上，HTTP 完整、往返采样充足、窗口内无丢失的试验轮次。四种模式都保留原有 UDP GSO。

| WARP 试验模式 | 并发 | 吞吐 MB/s | CPU ms/MiB | 节点空闲 RTT P50 | 节点负载 RTT P95 | 公网负载 RTT P95 |
|---|---:|---:|---:|---:|---:|---:|
| 发送批处理 | 16 | 29.65 | 33.45 | 214 ms | 217 ms | 227 ms |
| 接收 GRO | 16 | 33.26 | 29.53 | 214 ms | 259 ms | 300 ms |
| 发送批处理和接收 GRO | 16 | 37.79 | 26.16 | 214 ms | 337 ms | 355 ms |
| 发送批处理和接收 GRO | 24 | 37.56 | 26.84 | 214 ms | 279 ms | 312 ms |
| 接收 GRO | 24 | 35.46 | 28.25 | 214 ms | 346 ms | 279 ms |
| 发送批处理，重复 | 16 | 25.83 | 37.94 | 214 ms | 219 ms | 222 ms |

同进程交叉测试共 16 轮。其余 10 轮出现了端点切换、请求失败或 ping 丢失，包含该组全部基线轮次。连续几轮只有 0.23–0.37 MB/s，基线和三种试验模式都受影响。服务仍在线；样本不足以确定这段异常的原因。另一组独立重启测试中，基线两次 16 并发达到 29.19 和 30.87 MB/s，CPU 分别为 34.63 和 32.41 ms/MiB，负载 RTT P95 比各自空闲中位数高 9 和 2 ms。这两轮使用不同的公网路径。

发送批处理降低了系统调用次数，在完整链路上每 MiB 的 CPU 收益仍有波动。接收 GRO 能提高单核吞吐，同时测到了显著的负载延迟。生产配置保留 WireGuard 和 WARP 原有的 UDP GSO，WARP 的额外发送批处理与接收 GRO 仅用于此次试验。

## 单独验证 WireGuard GSO

在 s2 的独立网络命名空间内，让两个加密 tsnet 端点共用同一个逻辑 CPU。每轮传输 512 MiB，同时通过另一条 TCP 连接测小请求的 RTT，计时前后都确认 UDP 直连。以关、开、开、关、关、开的顺序切换两端 WireGuard 发送 GSO。下表为各三轮中位数，CPU 时间包含发送端和接收端。

| WireGuard GSO | 吞吐 MB/s | CPU ms/MiB | 负载 TCP echo RTT P95 |
|---|---:|---:|---:|
| 关闭 | 100.75 | 10.377 | 27.94 ms |
| 开启 | 265.17 | 3.887 | 3.44 ms |

该组隔离测量涵盖 WireGuard 和两端用户态 TCP 栈。真实客户端到公网同时经过跨网链路、WARP 及 CDN，其吞吐需使用前面的端到端测试衡量。

## 恢复生产配置后的公网验收

s2 全部服务线程固定在 CPU 1。生产版本使用软件 UDP GSO、内层 BBR、8 MiB 发送与 4 MiB 接收缓冲区，逐流日志关闭。两轮直连端点一致，客户端应用均无代理、无限速，所有已完成的下载均返回预期的 HTTP 206 与正文长度。

| 并发 | 吞吐 MB/s | 服务单核 CPU | CPU ms/MiB | 到 s2 空闲 P50 / 负载 P95 | 到公网空闲 P50 / 负载 P95 |
|---:|---:|---:|---:|---:|---:|
| 1 | 16.05 | 56.4% | 36.81 | 176 / 177 ms | 178 / 185 ms |
| 16 | 29.50 | 97.2% | 34.55 | 176 / 177 ms | 178 / 185 ms |

独立客户端的默认域名解析、IPv4/IPv6 HTTPS、显式 UDP/53、HTTP/3 与公网 ICMP echo 均通过，双栈 Cloudflare trace 均返回 `warp=on`。最终核对 systemd 服务为 active、enabled，节点已通告出口路由且 MASQUE 已连接。

## QUIC 接收复制与 HTTP/3 环形队列

同一 s2 单核出口、独立 Linux 客户端直连、应用无代理、无限速。QUIC 接收队列可以接管解析器已从解密缓冲区复制出来的 DATAGRAM；下一次读包可以立即复用原始缓冲区。另一个改动用环形队列保存 HTTP/3 流的待收数据报。HTTP/3 流队列的两种实现都按 FIFO 交付，容量为 32，满时丢弃新到的包，不增加定时等待。

**s2 本机微基准。** 原版与改动版在同一个逻辑 CPU 上各测三轮，下表为中位数。第一项解析 1200 字节载荷并完成入队和出队；第二项保持队列半满，反复入队和出队，测量队列本身。

| 操作 | 原版 ns/op | 改动后 ns/op | 原版 → 改动后分配 |
|---|---:|---:|---|
| 解析、入队、出队 | 354.0 | 210.9 | 2616 → 1336 B/op，4 → 3 次/op |
| HTTP/3 队列入队、出队 | 28.33 | 16.24 | 42 → 0 B/op |

**公网交叉测试。** 在同一试验进程内单独切换这两项改动，原有 UDP GSO、BBR 和 1 ms 突发窗口照常使用。每组先预热 7 秒，再统计约 8 秒内客户端收到的 HTTPS 正文、服务 CPU、HTTP/3 队列满丢弃和 RTT。按相反顺序复测，每格为两轮中位数。16 轮起止均为同一客户端侧 IPv6 直连端点，所有已完成的请求均为预期的 HTTP 206。

| 下行并发 | 试验模式 | MB/s | CPU ms/MiB | HTTP/3 队列丢弃/MiB | 每轮负载节点 RTT P95 减空闲 P50（ms） |
|---:|---|---:|---:|---:|---|
| 16 | 基线 | 24.93 | 38.97 | 288.35 | +1、+68 |
| 16 | 仅去掉复制 | 26.75 | 36.89 | 277.96 | +2、+1 |
| 16 | 仅环形队列 | 23.95 | 40.81 | 278.81 | +2、+2 |
| 16 | 两项同时开启 | 23.16 | 40.31 | 266.00 | +1、+1 |
| 24 | 基线 | 24.78 | 40.23 | 276.12 | +1、+2 |
| 24 | 仅去掉复制 | 29.36 | 33.98 | 249.57 | −1、+2 |
| 24 | 仅环形队列 | 22.34 | 47.54 | 323.65 | +55、+9 |
| 24 | 两项同时开启 | 23.00 | 43.09 | 308.72 | +114、+1 |

端点相同仍有公网抖动。24 并发的空闲节点 RTT 中位数逐轮落在 180–277 ms；负数表示该轮传输期间 RTT 回落。表中纳入了丢 ping 的轮次。单独去掉复制在两个并发级别均节省了每 MiB 的 CPU 时间；环形队列消除了自身的分配，整条链路的吞吐和队列丢弃次数仍有波动。

上传交叉测试共四轮，每轮 4 条连接各 POST 8 MiB，接收端完整确认 128 MiB。基线两轮均为 3.49 MB/s；两项同开为 3.43 和 3.76 MB/s。s2 生产采用去重复制，YAML 中 `warp.http3_receive_ring: false`。需要复查环形队列时可改为 `true` 并重启。

**生产版本直连验收。** s2 固定使用一个逻辑 CPU，本地客户端通过同一 IPv6 直连端点使用出口。下表使用关闭试验计数的二进制。升级前每档测一轮，升级后每档测两轮，以相反顺序复测。每轮节点空闲 RTT 中位数均为 184 ms。

| 下载并发 | 吞吐 MB/s（升级前 → 后） | CPU ms/MiB（升级前 → 后） | 节点负载 RTT P95，ms（升级前 → 后） |
|---:|---|---|---|
| 16 | 28.74 → 32.25、33.09 | 35.74 → 30.77、30.06 | 186 → 186、200 |
| 24 | 23.62 → 30.86、28.32 | 43.33 → 33.20、35.33 | 189 → 185、186 |

升级后单流下载为 19.01 MB/s。四路 HTTPS 上传合计交付 32 MiB，吞吐为 3.57 MB/s，四个请求均返回 HTTP 200。客户端通过出口完成 IPv4、IPv6 的 UDP DNS、ICMP Echo、HTTPS 和 HTTP/3 检查，WARP 检查返回 `warp=on`。16 并发最后一轮的节点负载 P95 比空闲高 16 ms，仍需较长观察才能判断尾延迟的变化。

## 减少数据路径上的暂存拷贝

- Tailscale 将 gVisor 发来的各段直接写入 WireGuard 发送缓冲，不先展平成临时切片。WARP 路由返回的 UDP/ICMP 包也移交一个包引用，在同一位置复制；读取或关闭队列时释放引用。
- gVisor 在进入入站过滤前释放校验视图；IPv6 无扩展头的 TCP、UDP 和 ICMPv6 本地交付不再构建扩展头迭代器。保留防火墙执行后的包头读取及传输层交付所需的所有权隔离。
- MASQUE 直接交付 CONNECT-IP 接收载荷，不复制到 MTU 暂存缓冲。发送时将 CONNECT-IP 和 HTTP/3 前缀及载荷一次写入 QUIC 队列自有缓冲；保留包长检查、MTU 截断和加密缓冲。

本地 Linux（WSL2，Core Ultra 7 270K Plus，Go 1.27.3）固定在同一逻辑 CPU 上交替运行对照。发包和 MASQUE 各 5 轮，IP 接收各 3 轮，取中位数。MASQUE 基准对照重建旧的两级暂存，只计帧组装和入队，不计加密、网络或对端处理。

| 片段 | 耗时 ns/op，前 → 后 | 堆分配 B/op，前 → 后 |
|---|---:|---:|
| Tailscale 发送，1200 字节 TCP 载荷 | 263.8 → 66.1 | 1280 → 0 |
| Tailscale 发送，8 段 TCP GSO | 1540 → 411 | 9728 → 0 |
| gVisor IPv4 UDP 接收 | 571.6 → 541.9 | 0 → 0 |
| gVisor IPv6 UDP 接收 | 812.6 → 553.6 | 160 → 80 |
| MASQUE DATAGRAM 组装和入队，1280 字节 | 434.4 → 162.4 | 4256 → 1440 |

```sh
go test tailscale.com/net/tstun -run '^$' -bench '^BenchmarkExitInjectedPacket$' -benchmem -cpu 1
go -C third_party/gvisor test ./pkg/tcpip/network/ipv6 -run '^$' -bench '^BenchmarkUDPReceive$' -benchmem -cpu 1
go -C third_party/quic-go test . -run '^$' -bench '^BenchmarkSendDatagramParts$' -benchmem -cpu 1
```

512 MiB 的 `TestExitSingleCoreTransfer` 在普通本地网络环境中前后均有快慢两档，无法稳定归因。在只启用 loopback 的独立网络命名空间里，前后各 3 轮，UDP 套接字接收错误增量均为 0；中位吞吐为 **403.28 → 463.37 MB/s**，CPU 为 **2.600 → 2.263 ms/MiB**，负载小请求 P95 为 **3.27 → 2.54 ms**。该测试覆盖两个本地 Tailscale 端点，不经过公网 WARP 或 s2；不能外推为公网吞吐提升。

## 本地 180 ms RTT、5% 随机丢包、1 Gbit/s

两个 tsnet 端点共用一个逻辑 CPU。隔离网络命名空间中仅启用 loopback，每次经过它增加 90 ms，两方向共用 1 Gbit/s 限速器，每次过队列独立随机丢弃 5%。关闭外层 UDP GSO，使 netem 按数据报抽样。发送端使用示例配置的 BBR、8 MiB 发送缓冲和 4 MiB 接收缓冲，接收端使用 tsnet 默认值。每轮预热 512 KiB，随后单流传输 8 MiB，另一条 TCP 连接回显单字节以测量应用 RTT。CPU 和峰值 RSS 包含两个端点及本地控制服务。公网 WARP 段和跨境链路上的突发丢包需另行测量。

在 Linux 上从项目根目录执行。将 CPU 号换成当前进程允许的编号。种子 23、37、49 分别从新命名空间起测；实际丢包位置还取决于包到达顺序。

```sh
go test -tags exitbench -c -o /tmp/exitbench tailscale.com/tsnet
sudo unshare -n sh -ec '
  ip link set lo up
  tc qdisc add dev lo root netem delay 90ms loss random 5% rate 1gbit limit 24000 seed 23
  /usr/bin/time -f "peak_rss_KiB=%M" env GOMAXPROCS=1 TS_DEBUG_DISABLE_UDP_GSO=true \
    TS_NO_LOGS_NO_SUPPORT=true taskset -c 4 /tmp/exitbench \
    -test.run "^TestExitSingleCoreTransfer$" -test.v -exitbench-mib=8 -exitbench-send-mib=8
  tc -s qdisc show dev lo
'
```

在 4 MiB 基线试跑的 CPU 采样中，TCP 发送端在 SACK 恢复时估计在途数据的 `SetPipe` 占进程 CPU 样本的 24%。改动后按序扫描发送队列和已确认区间，复用栈上暂存。1000 段、50 个确认区间的微基准从 36.54 µs 降至 2.61 µs，两者均为零堆分配。WARP 所用的 QUIC DATAGRAM 接收队列改为按需增长的环形队列。独立的 1200 字节解析、入队和出队基准从 181.6 降至 167.1 ns/op，分配从 1336 B、3 次降至 1312 B、2 次。该队列在上述 tsnet 传输中不参与收发。

```sh
go test gvisor.dev/gvisor/pkg/tcpip/transport/tcp -run '^TestSACKScan$' -bench '^BenchmarkSACKScan$' -benchmem -cpu 1
go -C third_party/quic-go test . -run '^$' -bench '^BenchmarkParseEnqueueReceiveDatagram$' -benchmem -cpu 1
```

下表为三个种子各跑一轮后的中位数，吞吐为应用有效载荷。原版与改动版使用相同测量代码。原版三个种子的单流吞吐依次为 2.08、5.68、2.72 Mbit/s；改动版为 4.24、3.76、2.96 Mbit/s。每个种子的单位流量 CPU 时间均有下降。吞吐和小请求尾延迟仍随随机丢包位置波动。

| 单流配置 | 吞吐 Mbit/s | CPU 占单核 | CPU ms/MiB | 峰值 RSS MiB | 空闲 / 负载 TCP 回显 P95 ms |
|---|---:|---:|---:|---:|---:|
| 原版，发送缓冲 8 MiB | 2.72 | 5.1% | 171.8 | 69.0 | 521 / 413 |
| 改动版，发送缓冲 8 MiB | 3.76 | 3.9% | 89.3 | 63.6 | 442 / 383 |
| 改动版，发送缓冲 1 MiB | 2.72 | 2.9% | 89.2 | 54.8 | 451 / 401 |

示例配置继续使用 8 MiB。另一次无丢包的 512 MiB 单流测试中，发送缓冲从 8 MiB 扩到 16 MiB 后，两档吞吐都约为 20 MB/s。带宽时延积约为 22.5 MB，但单独扩大本端发送缓冲没有带来相应提速。

用 `-exitbench-flows=4` 将同样的 8 MiB 均分到四条连接。改动版采用 8 MiB 发送缓冲时，种子 23、37 分别完成 5.20、8.72 Mbit/s，负载回显 P95 分别为 381、241 ms；种子 49 出现 TCP reset。采用 1 MiB 发送缓冲的同组四流测试，改动版三轮均出现 reset，原版三轮中一轮出现 reset。连接重置原因尚未定位，成功轮次的吞吐不能代表四流稳定性能。

## 原版 Linux 客户端的下载方向

在本地 WSL2（i9-14900HX）使用官方 Linux amd64 Tailscale 1.96.4 和内核 TUN 接收 HTTP 下载。服务器使用本项目的 tsnet、gVisor TCP 和 WireGuard 发送路径，所有服务线程固定在一个逻辑 CPU，`GOMAXPROCS=1`。客户端、负载生成器和模拟路由器另行运行。HTTP 响应由服务器本地产生，测量覆盖 Tailscale 段；公网源站和 WARP 的处理成本需单独计入。

两端各有独立的网络命名空间。中间路由器在每个方向限速 1 Gbit/s、增加 90 ms 并独立随机丢弃 5% 的 UDP 包。UDP GSO 在进入路由器前完成软件分段。原版客户端确认直连后，路由器在下载方向阻断本地 DERP 的 TCP 数据。客户端下载程序统计实际读取的 HTTP 正文字节。表中每次预热 18 秒后测量 30 秒；CPU 和峰值 RSS 来自服务进程，包含同进程的测试控制服务。

| 下载连接数 | 每连接服务端发送缓冲 | 基线 Mbit/s | 改动版 Mbit/s |
|---:|---:|---:|---:|
| 1 | 32 MiB | 9.71 | 10.35 |
| 256 | 192 KiB | 327.17、339.56、339.81 | 434.65、443.82、438.58 |
| 384 | 128 KiB | — | 529.36、446.52、529.48 |

256 连接使用同种子、同 CPU 的前后配对，表内依次为种子 47、59、71。吞吐中位数提高约 29%，两版 CPU 均约为单核的 99%。峰值 RSS 中位数从约 291 升至 348 MiB。384 连接为独立复测，种子为 49、53、57，CPU 为 97.6%–98.4%，峰值 RSS 约 367–420 MiB。不同轮次的 CPU 调度、包到达顺序和随机丢包位置会影响结果。

**120 秒持续下载。** 在同一台主机上单独运行最终版本，384 条连接、每条发送缓冲 128 KiB、服务器固定在 CPU 12。平均有效吞吐 **541.81 Mbit/s**；12 个连续 10 秒窗口为 **526.95–555.64 Mbit/s**。服务进程 CPU 为 97.6%，峰值 RSS 为 423.5 MiB，负载 ICMP RTT P95 为 214 ms。下载方向 netem 实际发送 8,338,984 包、丢弃 438,526 包，丢包比例为 5.00%。客户端从握手到测量结束均使用原版二进制。

另一次同机同时运行其他压测时，384 连接的 120 秒平均为 467.33 Mbit/s，CPU 98.5%，峰值 RSS 497.3 MiB，负载 RTT P95 209 ms。并行试跑 512 条连接、96 KiB 发送缓冲、服务端 `GOGC=180` 时为 477.39 Mbit/s，峰值 RSS 707.5 MiB。单独运行与并行运行的结果分别列出，不以最快窗口代表持续吞吐。

服务端在 SACK 恢复中复用当前 ACK 的确认区间，缓存待重传 TCP 段的载荷长度；对可用拥塞窗口内的新数据使用 GSO。TUN 读取时将已排队的小包合批，并为放不下的 GSO 包保留下一次读取的位置。根模块中 Tailscale 的加密和发送使用 `github.com/tailscale/wireguard-go/device`。仓库 `third_party/wireguard/device` 的同对端发送合批属于另一个模块，前述 tsnet 下载吞吐不应归因于该处改动。

**配置选择。** 下载应用已有数百条并发 TCP 连接时，可在现有 YAML 的 `tailscale` 段设置 `tcp_send_buffer_bytes: 131072` 复测 384 连接配置。服务器接收缓冲使用 4 MiB，客户端沿用 Linux TCP 接收窗口自动调节。此覆盖项只作用于 Tailscale 栈，省略或设为 0 时继承 `tcp.send_buffer_bytes`。维持示例中的 BBR、初始拥塞窗口 32 包、pacing 突发上限 24 包、1 ms 突发窗口与 UDP GSO。

单流跑 500 Mbit/s、RTT 180 ms 需要约 10.73 MiB 的未确认有效数据。128 KiB 的单流发送缓冲即使没有丢包，窗口上限也只有约 5.8 Mbit/s。该小缓冲配置适合高并发汇总；普通单连接下载请保留较大的缓冲。扩大到 32 MiB 后本次单流测试仍受丢包恢复限制。客户端应用需要自行提供并发请求。

**复测。** 从项目根目录编译测试服务，准备官方发行包中的 `tailscale` 和 `tailscaled`。脚本需要 Linux 的 sudo、iproute2（支持 netem seed）、ethtool、ping 和 Python 3。将下例中的目录和 CPU 编号换成本机值。CPU 编号只约束服务器进程。

```sh
go test -tags exitbench -c -o /tmp/exitbench tailscale.com/tsnet
scripts/bench-tailscale-download.sh /tmp/exitbench /path/to/tailscale-bin 12 131072 384 49 120
scripts/bench-tailscale-download.sh /tmp/exitbench /path/to/tailscale-bin 12 33554432 1 49 30
```

## 原版客户端经模拟 WARP 出口下载

下载正文由隔离命名空间里的 Linux HTTP 源站生成，经 TUN、模拟网关的 HTTP/3 CONNECT-IP 数据报、项目的 usque/WARP 接收栈、TCP 转发和 WireGuard 到达原版 Linux Tailscale 1.96.4 客户端。出口运行实际的 `cmd/exitnode`，固定在逻辑 CPU 12；网关、源站、协调服务和客户端独立运行。模拟网关使用一次性本地密钥；实验不连接 Cloudflare。

180 ms RTT、每方向 5% 独立随机丢包和 1 Gbit/s 限速施加在客户端与出口之间。出口和模拟网关之间为本地 veth，无额外注入的延迟或丢包。脚本确认出口路由经过客户端的 `tailscale0`、验证直连及 MASQUE 握手，并将下载方向 DERP 流量上限设为 64 kbit/s。CPU 与峰值 RSS 只统计出口进程；RTT P95 是负载中收到的源站 ICMP 回包的分位数。

在 i9-14900HX、WSL2 上使用种子 49。每条连接均从客户端实际读取 HTTP 正文，预热后才计时。384 连接每隔 20 ms 建立一条连接，全部发起后预热 18 秒。Tailscale 每流发送缓冲与两侧 TCP 栈共用的接收缓冲分开设置。

| 连接数 | 每流发送 / 接收缓冲 | 测量秒数 | 平均 Mbit/s | 出口 CPU | 峰值 RSS | 负载 RTT P95 | 连接结果 |
|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 32 MiB / 128 KiB | 30 | 8.42 | 5.6% | 120.3 MiB | 181 ms | 成功 |
| 96 | 256 KiB / 128 KiB | 60 | 278.76 | 94.7% | 306.9 MiB | 185 ms | 96 条均收到数据，无错误 |
| 384 | 128 KiB / 128 KiB | 120 | 294.86 | 99.4% | 404.7 MiB | 186 ms | 384 条均收到数据，其中 2 条超时 |

384 连接的 12 个连续 10 秒窗口为 279.73–303.22 Mbit/s，下载方向 netem 实际丢包 4.99%。该轮消耗了接近一个完整逻辑 CPU，脚本因连接超时返回失败。上文 541.81 Mbit/s 的测试在出口本地生成正文。加上模拟 WARP 数据路径后，本机未复现单核 500 Mbit/s。

在试验二进制中，将出口侧 HTTP/3 每流接收队列从 32 个数据报扩大到 256 个。384 连接同种子 49 的 120 秒平均降至 258.98 Mbit/s，2 条连接超时。更换种子 53 后为 192.47 Mbit/s，4 条连接超时，两个 10 秒窗口均为零。尽管若干窗口超过 320 Mbit/s，两轮均未通过持续下载检查。96 连接、种子 49 的扩大队列试跑为 198.29 Mbit/s，最后一个 10 秒窗口吞吐为零。项目继续采用默认的 32 个数据报。

早期试跑同时启动 384 条连接，模拟控制服务未设置节点在线标记。4 MiB 接收缓冲的一轮 60 秒平均 221.26 Mbit/s、峰值 RSS 3.42 GiB，7 条连接在测量期无进展。该轮的连接启动方式与控制服务行为均不同，无法把吞吐差异单独归因于缓冲大小。

复测还需要 OpenSSL 和 Linux TUN。从项目根目录执行，将客户端目录换为官方发行包所在目录：

```sh
bench=$(mktemp -d)
go test -tags exitbench -c -o "$bench/control" tailscale.com/tsnet
go build -o "$bench/w2-exit" ./cmd/exitnode
go build -tags exitbench -o "$bench/w2-peer" ./scripts/warpbench
W2_WARP_BIN_DIR="$bench" W2_RECEIVE_BYTES=131072 scripts/bench-tailscale-download.sh \
  "$bench/control" /path/to/tailscale-bin 12 131072 384 49 120
```

### 完整出口的 TCP 丢包恢复剖析

在相同 WAN 模型中，以 96 条 TCP 连接、256 KiB 发送缓冲和 128 KiB 接收缓冲采样整个出口进程。一轮带 CPU 采样的 30 秒下载为 246.06 Mbit/s。43.21 秒 CPU 样本中，系统调用占 17.52%，gVisor TCP 发送端的 `SetPipe`（估计丢包恢复期间的在途数据）累计占 12.15%。

将 `SetPipe` 使用的段长、标志和序列号放到重传链表指针旁边。遇到已被 SACK 完整确认的 GSO 段时，`NextSeg` 跳过整个段，保留部分确认时原有的逐 MSS 重传行为。96 个连接各保留 128 段的微基准在同一逻辑 CPU 上按旧、新、新、旧的顺序执行，旧版每次扫描为 2353、2395 ns，新版为 1728、1773 ns，均为零堆分配。可用以下命令复测当前版本：

```sh
go test gvisor.dev/gvisor/pkg/tcpip/transport/tcp -run '^TestNextSegSkipsAcknowledgedAggregate$' \
  -bench '^BenchmarkSetPipeActiveFlows$' -benchmem -cpu 1
```

160 连接的调参试跑采用 Tailscale 发送缓冲 192 KiB、接收缓冲 128 KiB，BBR 每次最多 32 个 MSS、突发窗口 10 ms。启用本机 CPU 剖析引导编译的中间版本（仅含字段布局和扫描循环的改动）在 30 秒内平均 339.72 Mbit/s，CPU 95.3%，峰值 RSS 332.7 MiB，负载 ICMP P95 为 187 ms。时长、并发和编译选项均与先前的 278.76 Mbit/s 轮次不同，两个数字不能用于计算补丁本身的提速比例。

同一模拟中，普通编译的完整改动版固定在逻辑 CPU 12，160 连接使用上述缓冲和 pacing 设置，WARP 设备队列为 256 包。测试控制服务公布固定的客户端和服务器 UDP 地址，测试 DERP 仅转发路径发现消息。直连数据报仍逐个经过限速和丢包队列。120 秒平均 **288.87 Mbit/s**，160/160 条连接有数据且无请求错误，12 个 10 秒窗口为 202.95–311.16 Mbit/s，出口 CPU 95.1%，峰值 RSS 329.2 MiB，负载 ICMP P95 为 186 ms。该轮使用共享 WSL 主机；长测期间的其他负载以及固定的端点发现条件均影响与旧结果的比较。

以正常的动态端点发现和参考配置测试 160 连接时，中间版本的 120 秒平均为 161.07 Mbit/s，出现两个没有正文交付的 10 秒窗口。所有轮次按完整窗口统计，500 Mbit/s 单核目标仍待验证。

在相同固定端点、逻辑 CPU、配置和网络种子下，用 `a4ebb24` 的 TCP 实现重建出口做对照。120 秒平均 184.73 Mbit/s，出口 CPU 54.9%，峰值 RSS 329.0 MiB，负载 ICMP P95 为 184 ms。最初四个窗口为 324.90–347.94 Mbit/s，随后有四个连续窗口没有正文交付。每个版本各测一轮，不能将均值差异归因于 SACK 扫描改动，也未确定停顿原因。

另用实验版将两侧 TCP 连接交给 Linux 内核，用 splice 转发，客户端方向启用 TUN GSO。384 条连接全部收到数据，120 秒平均为 214.07 Mbit/s，负载 ICMP P95 为 185 ms。该实验仅支持测试用的 IPv4 源站，未合入服务端。

最终代码用上述 CPU profile 做 PGO 编译，在同一固定端点配置下改用 256 条连接。120 秒平均 **298.88 Mbit/s**，256/256 条连接收到数据且无请求错误。每 10 秒的正文吞吐为 250.68–338.02 Mbit/s，出口 CPU 98.9%，峰值 RSS 357.3 MiB，负载 ICMP P95 为 186 ms。

### direct 出口的单条 TCP 下载

原版 Tailscale Linux 1.96.4 客户端经出口下载独立 IPv4 源站的 HTTP 正文。源站在本机独立网络命名空间，出口使用宿主机 TCP 连接源站。延迟、丢包和限速施加在客户端与出口之间的 Tailscale UDP 链路上，每个方向延迟 90 ms、随机丢包 5%、带宽上限 1 Gbit/s。每个出口进程的所有线程固定到一个逻辑 CPU，Go 并行度为 1。

`tcp.rack_loss_detection` 在客户端一侧的出口 TCP 栈上启用 RACK，利用发包时间和接收方的确认识别丢包。启用 RACK 时，BBR 用累计确认和选择性确认（SACK）共同采样已交付的数据，后续补齐缺口时会扣除已经计数的字节。处理 GSO 聚合段时，覆盖整段的确认才会将该段标记为已交付。收到与当前最小 RTT 相等的新样本会刷新采样时间。

复测时，复制示例配置并在对应 YAML 节点修改参数。单流配置使用 `egress.mode: direct`、`congestion.type: bbr`、`congestion.bbrProfile: standard` 和 `tcp.rack_loss_detection: true`。对照组关闭 RACK，使用初始拥塞窗口 32 MSS、24 MSS / 1 ms 的发包突发限制和 32 MiB 的 Tailscale TCP 发送缓冲。两组的 TCP 接收缓冲均为 128 KiB。

筛选中，RACK 配合 64 MSS 初始拥塞窗口、16 MSS / 2 ms 发包突发限制、16 MiB 发送缓冲，在种子 49、53、57 的三轮 60 秒测量中分别得到 27.83、42.06、40.46 Mbit/s。这三轮用的是加入 SACK 交付采样的中间版本。最终配置可在示例 YAML 的对应节点覆盖以下字段：

```yaml
egress:
  mode: direct
congestion:
  type: bbr
  bbrProfile: standard
  initial_cwnd_packets: 64
  pacing_burst_packets: 16
  pacing_burst_window: 2ms
tailscale:
  tcp_send_buffer_bytes: 16777216
tcp:
  rack_loss_detection: true
  receive_buffer_bytes: 131072
```

把合并了这些字段的完整配置保存为 `$bench/profile.yaml`，使用上文构建的三个测试二进制。下例固定 CPU 12、发送缓冲 16 MiB、并发 1、种子 49、测量 120 秒：

```sh
W2_WARP_BIN_DIR="$bench" W2_BENCH_CONFIG="$bench/profile.yaml" \
W2_EGRESS=direct W2_MAX_PROCS=1 W2_ONE_WAY_MS=90 W2_LOSS_PERCENT=5 W2_RECEIVE_BYTES=131072 \
scripts/bench-tailscale-download.sh "$bench/control" /path/to/tailscale-bin 12 16777216 1 49 120
```

在合入主分支的版本上，采用同一二进制切换配置。每个种子的两轮分别预热 18 秒、测量 120 秒，同一种子固定在同一个逻辑 CPU。种子 53 先跑调优组，另两组先跑对照。不同种子在共享 WSL 主机的不同核心上并行，结果同时包含同机调度波动。

| 种子（逻辑 CPU） | 对照平均 Mbit/s | 调优平均 Mbit/s | 调优的 10 秒窗口范围 Mbit/s | 调优 CPU | 调优峰值 RSS | 调优负载 RTT P95 |
|---|---:|---:|---:|---:|---:|---:|
| 49（12） | 13.85 | 43.46 | 17.98–58.06 | 37.2% | 130.2 MiB | 196 ms |
| 53（10） | 11.65 | 54.27 | 38.88–61.81 | 49.0% | 154.3 MiB | 211 ms |
| 57（16） | 10.52 | 22.66 | 0.21–51.38 | 29.1% | 155.9 MiB | 221 ms |

六轮都在每个 10 秒窗口交付了正文，没有 HTTP 错误。三轮单流平均吞吐的中位数从 11.65 增至 43.46 Mbit/s。三个对照组的负载 RTT P95 均为 183 ms。种子 57 在部分窗口仍出现明显停顿，上述调优偏向吞吐。

另外在逻辑 CPU 6 串行复测较大窗口配置。开启 RACK，发送缓冲 32 MiB，接收缓冲 128 KiB，初始拥塞窗口 128 MSS，发包突发限制 32 MSS / 10 ms。合入主分支后的三轮均为 120 秒单连接，全部窗口有正文交付：

| 种子 | 平均 Mbit/s | 最快 10 秒 Mbit/s | CPU | 峰值 RSS | 负载 RTT P95 |
|---|---:|---:|---:|---:|---:|
| 49 | 50.99 | 56.07 | 37.2% | 131.3 MiB | 185 ms |
| 53 | 39.90 | 61.31 | 35.1% | 158.6 MiB | 201 ms |
| 57 | 46.51 | 59.37 | 53.2% | 212.9 MiB | 224 ms |

三轮均值的中位数为 46.51 Mbit/s。这组测试的 CPU 和运行顺序与 16 MiB 组不同，且同时调整了三个 BBR 参数，不能把差距归因于缓冲大小。种子 53 最慢的 10 秒只有 0.52 Mbit/s。两种配置都未达到 500 Mbit/s 单流目标。
