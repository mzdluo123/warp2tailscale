# warp2tailscale

将一台 Linux 主机作为 Tailscale 出口。默认通过 Cloudflare WARP（MASQUE）访问公网，也可通过宿主机网络直接出站。客户端选中出口节点后，普通应用即可按系统路由访问公网。两种模式都在节点内的 gVisor 用户态网络栈接管客户端侧 TCP。

```text
Tailscale 客户端 ⇄ WireGuard ⇄ tsnet ┬─ TCP 中继 ───┬─ WARP 内存网络栈 ⇄ MASQUE ⇄ 公网
                                     └─ UDP/ICMP NAT ┘
Tailscale 客户端 ⇄ WireGuard ⇄ tsnet ── TCP/UDP 中继 ── 宿主机套接字 ⇄ 公网（direct）
```

## 协议支持

| 流量 | `warp`（默认） | `direct` |
|---|---|---|
| 公网 IPv4 / IPv6 TCP | 通过 WARP gVisor 栈连接公网。 | 通过宿主机 TCP socket 连接公网。 |
| 公网 IPv4 / IPv6 UDP | WARP 内存栈做源地址转换。 | 按流使用宿主机 UDP socket。 |
| Tailscale 出口 DNS | PeerAPI 检查客户端权限和查询名，再经 WARP 向 `dns.upstreams`（默认 `1.1.1.1`、`1.0.0.1`、`2606:4700:4700::1111` 的 53 端口）查询。 | 同样的 PeerAPI 校验，经宿主机连接 `dns.upstreams`。 |
| 公网 IPv4 / IPv6 ICMP | 支持 echo 和流关联的 ICMP 错误，包括超时、不可达和 MTU 通知。 | 支持 echo。UDP socket 收到的不可达、Packet Too Big 等错误目前不会转成客户端侧 ICMP 报文。 |

出口 DNS 和代理解析共用一个解析器：按顺序尝试 `dns.upstreams`，每个上游保持一条可流水线复用的 TCP 连接（RFC 7766），空闲 10 秒后关闭；未命中缓存的查询只需一个往返，不再每次握手。成功和否定应答（NXDOMAIN、NODATA，按 SOA 计算）按 TTL 缓存，最长 1 小时，`dns.cache_entries` 控制条数（0 为 4096，-1 关闭）。缓存按除事务 ID 外的完整查询报文区分（包括大小写、标志位和 EDNS 选项），超过 4096 字节的查询直接转发且不缓存，返回时按已缓存时长递减各记录 TTL。

`policy.udp: all` 允许任意公网目的端口，默认拦截 UDP/443 上可识别的 QUIC 流量。`dns-only` 限制为 UDP/53。PeerAPI DNS 在两种模式下都使用 TCP。设置 `policy.icmp: true` 开启公网 echo。 直连在隔离网络中验证了双栈 1200 字节 UDP 回显。超过 Tailscale MTU 的 UDP 回包依赖客户端路径上的分片重组，2400 字节 IPv4 回显在 tsnet 客户端测试中超时。

拦截依据 QUIC v1/v2 的长包头，静默丢弃 Initial、0-RTT 和 Handshake，不猜测短包头或未知版本。支持回退的 HTTP/3 客户端可改用 TCP；仅支持 QUIC 的连接会失败。设 `policy.block_quic_443: false` 并重启可恢复 UDP/443 上的 QUIC 转发。此开关不影响 WARP 自身的 MASQUE HTTP/3 隧道。

WARP 会话断开时，节点关闭该会话中的连接，并拒绝新的出口连接，直到隧道恢复。WARP 公网测试中，HTTP/3、双栈 ping 以及 160 和 1200 字节的 UDP 回显成功。2400 字节的 UDP 回显双栈均超时，节点已观察到 IP 重组并向 WARP 发送分片。内存网络中的双栈大数据报往返测试通过。IPv6 含多重扩展头的报文沿用 Tailscale 内层解析器的限制。

## 在 Linux 上运行

需要 Go 1.27.5 或更新版本，以及一个可注册设备的 Tailnet 账号。WARP 模式还需要可建立 MASQUE 连接的网络。在仓库根目录构建，本地修改的依赖由根模块的 `replace` 指向。

```bash
mkdir -p bin
CGO_ENABLED=0 go build -o bin/exitnode ./cmd/exitnode
(cd third_party/usque && CGO_ENABLED=0 go build -o ../../bin/usque .)
cp config.example.yaml config.yaml
install -d -m 700 state/warp state/tsnet
```

**WARP 模式。** 省略 `egress.mode` 时使用 `warp`。已有 usque 注册文件可用 `install -m 600 /path/to/warp.json state/warp/config.json` 安装。首次注册可执行以下命令并按提示阅读和接受 Cloudflare 条款。

```bash
(umask 077 && ./bin/usque -c state/warp/config.json register)
chmod 600 state/warp/config.json
```

**直连模式。** 在配置文件中设置以下选项。可以删除整个 `warp` 段并跳过 WARP 注册和 usque 构建。

```yaml
egress:
  mode: direct
```

公网 IPv4 和 IPv6 分别使用服务进程所在网络命名空间的路由。宿主机应使用自己的公网出口，并避免将默认路由指回这个 Tailscale 出口。启用 `policy.icmp` 时，Linux 的 `net.ipv4.ping_group_range` 必须包含服务用户的组 ID，程序会在启动时检查双栈 ping socket 权限。可设 `policy.icmp: false` 仅运行 TCP 和 UDP。

**加入 Tailnet。** 以下 Bash 命令交互式读取 Tailscale auth key。后续启动会复用 `state/tsnet` 中的设备身份。

```bash
read -rsp 'Tailscale auth key: ' tskey && echo
TS_AUTHKEY="$tskey" ./bin/exitnode -config config.yaml
```

在 Tailscale 管理后台批准该设备作为出口节点，再在客户端选择配置中的节点名并启用 Tailscale DNS。独立客户端可以用以下命令检查默认 DNS 和实际公网出口。WARP 模式的 trace 应包含 `warp=on` 或 `warp=plus`。直连模式的 `ip=` 应与宿主机直接访问同一目标时一致。

```bash
curl --noproxy '*' -fsS https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|warp)='
dig @100.100.100.100 example.com AAAA
```

常驻部署使用 `tailscale.port: 0` 自动选择隧道的 UDP 监听端口，客户端通过 Tailscale 发现当前端点。已有部署切回自动选择时，还需移除 systemd 配置中的 `W2_BIND_IPV4_PORT`，执行 `systemctl daemon-reload` 并重启服务。重启后从客户端运行 `tailscale ping <节点名>`，输出中的公网地址和端口表示直连，`DERP(...)` 表示中继。Tailnet 内的代理地址和端口独立于公网 UDP 端口。

临时对比特定 IPv4 端口时，可将 `W2_BIND_IPV4_PORT` 设为 1–65535。它优先于 Tailnet 的端口随机化设置，本地绑定失败后才尝试其他端口。远端防火墙丢包不会导致本地绑定失败，测试结束后应移除该设置。[Windows 单 TCP 的端口对照](docs/research/2026-12-04-windows/README.md)

常驻部署可使用仓库中的 systemd 单元。它以 `warp2tailscale` 用户运行，从 `/opt/warp2tailscale/exitnode` 启动，读取 `/etc/warp2tailscale/config.yaml`。配置内的相对路径以工作目录 `/var/lib/warp2tailscale` 为基准。首次注册与后续服务应使用同一个状态目录和服务用户。[systemd 单元](deploy/warp2tailscale.service)

计划重启时，出口先拒绝新的 TCP 连接，再通过仍在线的 Tailscale 隧道向存续连接发送 RST。`tcp.shutdown_grace_period` 为报文送出和处理客户端响应预留时间，默认 2 秒。正常完成的 TCP 传输继续使用 FIN。断电、强制终止或链路丢包时，客户端仍可能超时。

出口节点和 Tailnet 代理中继的 TCP 连接只要任一方向仍有数据流动就保持打开。双向无数据达到 `tcp.idle_timeout`（默认 1 小时）时，节点关闭两端；对端停止读取、发送缓冲一直写不进去也算无进展。SSH、WebSocket 等长连接如果可能静默超过 1 小时，应开启应用层 keepalive 或调大该值。

## Tailnet 单端口 HTTP / SOCKS5 代理

在同一出口节点上设置以下配置并重启。代理默认关闭。启用后，Tailnet 客户端可以在应用中指定节点的 Tailscale IP 或 MagicDNS 名称，无需先将它选作系统出口。

```yaml
proxy:
  enabled: true
  listen: ":1080"
  max_brutal_mbps: 1000
  brutal_copy_mode: none
  max_brutal_mbps_per_peer: 0
  idle_timeout: 5m
```

同一 TCP 端口接受明文 HTTP 转发、HTTP CONNECT 和 SOCKS5。默认免认证，可用 Tailnet 访问规则限制客户端。目的域名经同一 DNS 解析器查询，仅连接策略允许的公网地址。TCP 目标同时查询 A 和 AAAA，按 Happy Eyeballs（RFC 8305）优先尝试 IPv6、两族交替，每 250 ms 或上一个尝试失败时发起下一个，先建立的连接胜出；只有 A 先返回时最多等 AAAA 50 ms。UDP 目标仍先用 IPv4 地址。SOCKS5 UDP ASSOCIATE 在节点同地址族的 Tailnet IP 上分配临时 UDP 端口，客户端需要能访问返回的端口。中继遵守 `policy.udp` 和 `policy.block_quic_443`，控制连接关闭或双向空闲达 `idle_timeout` 时释放。超时设为 0 时使用 5 分钟。

```bash
curl --proxy http://warp-bbr-exit-mvp:1080 https://example.com/
curl --proxy http://warp-bbr-exit-mvp:1080 --proxy-user 'speed:500' http://example.com/
curl --proxy socks5h://warp-bbr-exit-mvp:1080 --proxy-user 'speed:12.5' https://example.com/
```

不填代理用户名和密码时，客户端侧 TCP 默认使用 BBR，与出口节点的全局 `congestion.type` 独立。要使用 Brutal，HTTP Basic 和 SOCKS5 都只填用户名 `speed`，密码填目标速率。例如 `speed:40` 表示 40 Mbps。速率默认以十进制 Mbps 表示，支持 `k` / `kbps`、`m` / `mbps`、`g` / `gbps`（忽略大小写），例如 `500k`、`12.5`、`1Gbps`。下限为 0.5 Mbps，上限为 `proxy.max_brutal_mbps`，设为 0 或省略时使用 1,000,000 Mbps。用户名或速率无效时，HTTP 返回 400，SOCKS5 用户名密码协商失败。

管理员在服务端 YAML 中统一设置代理 Brutal 连接的副本策略和窗口增益，修改后重启节点。

| `proxy.brutal_copy_mode` | 首发份数 | 每次重传份数 |
|---|---:|---:|
| `none`（默认） | 1 | 1 |
| `repair` | 1 | 2 |
| `redundant` | 2 | 2 |

副本与原始数据共享速率预算。例如设置 `redundant` 后，`speed:40` 在丢包补偿前最多传输约 20 Mbps 的有效载荷。窗口增益沿用 `congestion.brutal.cwnd_gain`，默认 2.0，范围 0.5–8.0，步长 0.1。副本策略只对代理的 Brutal 连接生效。

**旧客户端迁移**

使用 `speed-repair` 或 `speed-redundant` 的客户端改用 `speed`，由管理员选择 `repair` 或 `redundant`。密码中去掉 `@增益`，例如 `40@2` 改为 `40`。原来使用 `speed:bbr` 或其他用户名选择 BBR 的客户端请清空用户名和密码。

发送端按字节区间记录已成功提交过副本的序号。DSACK 落在这些区间内时仍计入统计，RACK 只用其余 DSACK 推断是否需要放宽乱序等待。记录范围覆盖累计 ACK 后方最多 1 GiB 的序号空间，最多保存 512 个区间。历史对照见[全程双发](docs/research/2026-12-04-loss-recovery/README.md)和[仅重传双发](docs/research/2026-12-04-loss-recovery/retransmit-only/README.md)。

同一设备请求相同速率的 TCP 连接共享发送预算，设备身份查询失败时按客户端 IP 分组。不同速率各自成组，但同一设备所有活跃速率之和不能超过 `proxy.max_brutal_mbps_per_peer`（0 表示沿用 `max_brutal_mbps`），同时存在的不同速率数不超过 `proxy.max_brutal_groups_per_peer`（0 表示 4）。超出时 HTTP 返回 429，SOCKS5 子协商失败；加入已有速率组的连接不额外占用额度，连接关闭后额度释放。使用 SOCKS5 时客户端可同时提供两种认证方法，节点优先选择用户名密码以读取调速参数。可设置 `logging.quiet_flows: false` 查看流日志及 TCP 指标。

## TCP 调优

修改 YAML 后重启节点。缓冲区按连接设置，在客户端侧 gVisor 栈及启用 WARP 时的公网侧 gVisor 栈上生效。两种出站模式下，拥塞算法和 BBR 参数都作用于节点向 Tailscale 客户端发送数据的内层 TCP。直连的公网侧 socket 使用宿主机 TCP 设置。[完整示例配置](config.example.yaml)

| 配置项 | 可选值 | 示例配置 |
|---|---|---|
| `congestion.type` | `bbr`、`cubic`、`reno`、`brutal` | `bbr` |
| `congestion.bbrProfile` | `conservative`、`standard`、`aggressive`，省略时使用 `standard`。同样作用于代理选择的 BBR 连接 | `standard` |
| `congestion.initial_cwnd_packets` | 4–128 个 MSS，0 使用默认值 | 32 |
| `congestion.pacing_burst_packets` | 每次发包最多 1–32 个 MSS，0 使用栈默认值 1 | 24 |
| `congestion.pacing_burst_window` | 0–10 ms，以当前速率限制每一批可提前发送的数据量，0 仅使用包数限制 | 1ms |
| `congestion.max_pacing_bytes_per_second` | 每条客户端方向 TCP 的 pacing 速率上限，0 由 BBR 估算 | 0 |
| `congestion.brutal.server_upload_mbps` | 本实例所有 Brutal 下载共享的服务器上行容量，0 关闭 | 0 |
| `congestion.brutal.client_download_mbps` | 每台设备所有 Brutal 下载共享的下行容量，显式 0 关闭 | 见下文 |
| `congestion.brutal.target_mbps_per_peer` | 全局 Brutal 的每设备目标有效吞吐，未填时依次使用设备下行和服务器上行，三者至少指定一个正值 | — |
| `congestion.brutal.cwnd_gain` | 窗口增益，0.5–8.0，步长 0.1 | 2.0 |
| `warp.receive_queue_datagrams` | QUIC 连接和 HTTP/3 流各自暂存的入站数据报数，32–65536，0 使用 1024。读取方来不及调度时，突发在此等待而不是被丢弃。[2 核测试](docs/single-core.md#2-核-1-gbps-的-warp-接收路径) | 0 |
| `warp.http3_receive_ring` | HTTP/3 流用环形队列保存待收数据报，容量同上，重启生效。 | `false` |
| `warp.packet_queue_packets` | WARP 出口队列容量，1–256 包，0 使用默认值 32 | 32 |
| `policy.block_quic_443` | 公网出口识别并丢弃发往 UDP/443 的 QUIC；省略时默认开启。 | `true` |
| `runtime.max_procs` | Go 同时执行的逻辑处理器数，0 使用运行时默认值 | 1 |
| `runtime.udp_gso` | `true` 允许 WireGuard 和 MASQUE 使用 UDP GSO，`false` 在本进程禁用。省略时沿用两个库的环境设置。重启后生效。 | `true` |
| `tailscale.tcp_send_buffer_bytes` | 单独设置出口向客户端发送数据的每连接 TCP 缓冲。0 继承 `tcp.send_buffer_bytes`，可设为 4096–67108864 字节 | 0 |
| `tcp.rack_loss_detection` | 在面向 Tailscale 客户端的 TCP 栈启用 RACK，使用发送时间和选择性确认识别丢包。省略时默认开启，显式设为 `false` 关闭。[单流测试配置与结果](docs/single-core.md#direct-出口的单条-tcp-下载) | `true` |
| `tcp.send_buffer_bytes` | 4096–67108864 字节，0 使用栈默认值 | 8388608（8 MiB） |
| `tcp.receive_buffer_bytes` | 同上 | 4194304（4 MiB） |

BBR 三档采用 Hysteria 2 的增益和启动退出轮数。表中窗口增益乘以测得的带宽时延积，得到基础拥塞窗口。启动时，带宽增长不足 25% 的连续轮数达到表中阈值后，发送端开始排空队列。[Hysteria 2 参数来源](https://github.com/apernet/hysteria/blob/38026c0c0f023d218becccc37dae1028803e1438/core/internal/congestion/bbr/bbr_sender.go#L132-L166)

| BBR 档位 | 启动发送增益 | 启动 / 排空窗口增益 | 稳态窗口增益 | 启动退出轮数 |
|---|---:|---:|---:|---:|
| conservative | 2.25 | 1.75 | 1.75 | 2 |
| standard | 2.885 | 2.0 | 2.0 | 3 |
| aggressive | 3.0 | 2.25 | 2.5 | 4 |

三档都使用 gVisor 的 TCP 交付样本。应用暂时没有更多数据可发时，BBR 保留已有带宽峰值，低速样本也不计入启动退出轮数。恢复持续发送后，估计仍能随链路降速。空闲超过重传超时（RTO）后再发送时，TCP 仍会将重启窗口限制在配置的初始窗口以内。双方协商 SACK 后，关闭 RACK 的连接也会立即计入乱序交付的字节。`conservative` 跨 ACK 聚集区间核对带宽估计，在低增益探测阶段等待在途量回落，也会在启动重传达到半个初始窗口时检查并修正一次过高的发送速率。`aggressive` 在启动时就允许成批到达的 ACK 增大目标窗口。两种新档位的额外窗口最多为一个带宽时延积。`standard` 沿用原有的窗口和发包增益。打开逐流日志后可从 `cc=bbr` 记录的 `profile` 字段核对生效的档位。

### 按实际线路带宽配置 Brutal

例如服务器上行 1000 Mbps、每台设备下行 80 Mbps，将以下字段合入现有配置并重启。代理使用 `speed:80`，无需手动扣除重传和隧道开销。未提供凭据的代理 TCP 连接仍使用 BBR。

```yaml
proxy:
  enabled: true
  brutal_copy_mode: none
congestion:
  type: bbr
  brutal:
    server_upload_mbps: 1000
    client_download_mbps: 80
tcp:
  rack_loss_detection: true
```

两个上限独立生效，单位为十进制 Mbps，非零值范围 0.5–1,000,000。同一设备的不同 `speed` 组和 Brutal 出口连接共用下行额度。两台设备最多各用 80 Mbps，若服务器上行设为 120 Mbps，两台合计还受 120 Mbps 限制，分配比例不固定。代理的 `max_brutal_mbps` 和 `max_brutal_mbps_per_peer` 仍检查申请额度。省略设备下行且启用代理时，依次取这两项中的每设备上限、单次申请上限，均为 0 时不限。已有配置如需保留原来的有效载荷调速行为，可显式设置 `client_download_mbps: 0`。

发送端按分段后的包长计入 TCP/IP、WireGuard 填充和封装、UDP 及外层 IPv6 头，IPv4 直连会略保守。重传和副本逐次计费。该机制控制客户端方向 Brutal 的平均发送速率，允许毫秒级突发，不能保证网卡瞬时速率。BBR、其他流量、DERP 中继额外开销和链路层开销不在预算内。

设置 `congestion.type: brutal` 并启用示例中的 `brutal` 配置块后重启。目标速率按 Tailscale 稳定节点 ID 分组，同一设备的 IPv4 和 IPv6 下载共用预算；身份暂时不可解析的连接进入本实例共享的匿名组。组内连接取消发送预约时，其他连接保留原定的发送时刻，新预约可以复用退回的空档。未设置服务器上行限制时，不同设备的总目标可以超过出口上行容量。发送速率根据近期丢包补偿，接收窗口、路径容量以及出口 CPU 仍限制有效吞吐。例如 500 Mbit/s、180 ms RTT 的单连接需要约 11.25 MB 在途有效数据。将 `logging.quiet_flows` 设为 `false` 后，可查看对端 ID、组成员、组已发字节、确认比例、窗口、重传和发送速率。回退时设为 `type: bbr`、`bbrProfile: standard` 并重启。

用户态控制器依据 TCP Brutal v2.0.1 的公开算法独立实现，与当前 WARP 和 direct 出口共用客户端侧 TCP 栈。上游 Linux 模块及其工具按 GPL-3.0 分发。[上游固定版本](https://github.com/HyNetworks/tcp-brutal/tree/d2397ff8bca04a29fd2de01cf7d2d4b825224de8) · [本地跨太平洋链路模拟和复测方法](docs/tcp-brutal.md)

同一台出口节点、同一个双栈客户端和同一公网 CDN，使用无代理 HTTPS 分段下载，每组 5 次、每次 15 MiB。下载时每 200 ms 向出口节点的 Tailscale 地址发一个 ping。下表给出各轮吞吐、RTT 和出口服务每传输 1 MiB 消耗的 CPU 时间的中位数。

| BBR 突发 / 时间上限 / 单流速率上限 / Go 并行度 | 吞吐 MB/s | 空闲 RTT P50 | 下载时 RTT P95 | CPU ms/MiB |
|---|---:|---:|---:|---:|
| 16 MSS / 关闭 / 自动 / 自动 | 5.96 | 184 ms | 186 ms | 56.78 |
| 16 MSS / 关闭 / 自动 / 自动（另一时段） | 3.06 | 203 ms | 237 ms | 114.10 |
| 32 MSS / 2 ms / 12 MB/s / 2 | 4.97 | 175 ms | 178 ms | 65.62 |
| 16 MSS / 2 ms / 24 MB/s / 自动 | 4.90 | 217 ms | 228 ms | 71.00 |

上表中 Go 并行度为 2 的测试使用 32 MSS、2 ms 的突发上限和 32 包的 WARP 队列。表内各轮在下载开始、结束时均确认 Tailscale 直连。不同轮次可能走不同的 IPv4 或 IPv6 公网端点，空闲 RTT 也随之变化。CPU 统计包含服务同时处理的其他流量，表中差异不能全归因于配置。另一次非稳定路径测试中，下载期间的 RTT P95 达到 1001 ms。当时选用的配置也遇到过持续 120 秒的下载超时，当次只收到约 4 MB，采到的 250 个 ping 中丢失 46.4%。这些测试没有注入丢包。

## 验证

### 单核吞吐和延迟

要给整个出口进程分配一个逻辑 CPU，可在 systemd 服务的 `[Service]` 中设置 `CPUAffinity=1`，并将 YAML 的 `runtime.max_procs` 设为 `1`。将 CPU 编号换成该主机可用的编号。前者约束所有线程，后者控制 Go 的执行并行度。

在支持 x86-64-v4 的 Linux amd64 主机上，可用以下命令构建针对该指令集的出口程序。通用构建命令见上文。

```sh
CGO_ENABLED=0 GOAMD64=v4 go build -trimpath -o bin/exitnode ./cmd/exitnode
```

下面的测试在一个逻辑 CPU 上运行两个 tsnet 端点，传输 512 MiB，同时通过第二条 TCP 连接测量小请求的往返时间。输出包括应用吞吐、CPU 时间、空闲和负载下的 RTT P95。它只测 Tailscale 段。测完整出口时，另从独立客户端经 WARP 做不限速 HTTPS 下载，同时测到出口和公网地址的 RTT，并记录直连端点是否切换。

```sh
CGO_ENABLED=0 GOAMD64=v4 go test -tags exitbench -c -o bin/exitbench tailscale.com/tsnet
GOMAXPROCS=1 TS_NO_LOGS_NO_SUPPORT=true taskset -c 1 bin/exitbench \
  -test.cpu=1 -test.run '^TestExitSingleCoreTransfer$' -test.v
```

s2 上启用 `runtime.udp_gso` 后，WireGuard 实际将多个数据报交给 Linux 做软件分段。一个直连端点保持稳定的测试时段内，单流三轮下载的中位数为 13.60 MB/s，16 流为 28.63 MB/s；空闲 RTT 为 177 ms，下载时的 RTT P95 分别为 178 和 179 ms。另一个时段在 24 流下出现过明显的延迟波动。详细的上传、下载系统调用、GSO 开关对照和 WARP 试验结果见验收记录。[单核验收记录](docs/single-core.md)

原版 Linux 客户端下载压测可单独限制服务器到一个逻辑 CPU，并在两端之间逐包注入 5% 丢包、180 ms RTT 和 1 Gbit/s 带宽限制。脚本同时测量客户端收到的 HTTP 正文、服务器 CPU、峰值 RSS 和负载 RTT。单连接与数百连接的结果及发送缓冲配置见[原版客户端下载测试](docs/single-core.md#原版-linux-客户端的下载方向)。

### BBR 三档的本地跨太平洋模拟

2026-12-09 在同一台 WSL2 主机运行原版 Linux Tailscale 1.96.4 客户端。用 Go 1.27.4 分别编译旧版 `3d18ba3` 和首次支持三档的 `6d0e849`。旧版使用 `standard`，新版用同一出口二进制切换三档。各轮核对 UDP 直连、出口路由和双栈源站，按客户端收到的 HTTP 正文字节计算吞吐。netem 在外层 UDP 分段后按包抽样，双向各延迟 90 ms、各限速 1 Gbit/s。下载方向使用表中种子，反向种子加 1。[复测脚本](scripts/bench-tailscale-download.sh)

- **direct 单流**使用双向各 5% 随机丢包，开启 RACK，初始窗口 64 MSS，突发限制 16 MSS / 2 ms，发送和接收缓冲分别为 16 MiB 和 128 KiB。每轮预热 18 秒、测量 120 秒。四个种子在独立命名空间并行，出口分别固定在 CPU 12、10、16、14，每个种子轮换四组的执行顺序。逐流日志用于核对生效档位和重传。[单流预设与命令](docs/single-core.md#direct-出口的单条-tcp-下载)
- **WARP 96 流**使用本地 MASQUE 网关，双向各 1% 随机丢包，沿用示例的初始窗口 32 MSS、突发限制 24 MSS / 1 ms，关闭 RACK 和逐流日志。每连接发送和接收缓冲分别为 1 MiB 和 256 KiB，出口 Go 并行度为 6。每轮预热 18 秒、测量 30 秒。两个种子同时运行，各用独立 CPU 集合。[多流预设与命令](docs/tcp-brutal.md#本地跨太平洋链路模拟)

下表的种子列是单轮平均有效吞吐，单位 Mbit/s。从「中位吞吐」起，各列均取四个种子的中位数。「最慢 10 秒」先取每轮最低的 10 秒吞吐。RTT 是负载中的 ICMP P95，CPU 为出口进程用量（100% 对应一个逻辑 CPU）。重传是发送端逐流日志中每 MiB 已交付数据的重传调用次数，按测量区间两端最近的日志差值估算，GSO 聚合会影响计数。单流逆序复测固定同一种子的 CPU 和参数，只交换旧版与保守档的先后顺序。

| 出口 | BBR 档位 | 种子 49 | 种子 53 | 种子 57 | 种子 61 | 中位吞吐 | 最慢 10 秒 | RTT ms | CPU % | 重传次/MiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| direct | 旧版 standard | 101.65 | 66.16 | 63.47 | 75.61 | 70.89 | 49.70 | 183.0 | 22.7 | 140.5 |
| direct | standard | 58.90 | 62.51 | 58.43 | 84.76 | 60.71 | 37.58 | 183.0 | 22.5 | 164.4 |
| direct | conservative | 107.07 | 97.89 | 63.68 | 62.71 | 80.79 | 45.63 | 183.0 | 23.6 | 133.1 |
| direct | aggressive | 58.82 | 65.59 | 101.26 | 62.17 | 63.88 | 41.77 | 183.0 | 24.1 | 195.4 |
| WARP | 旧版 standard | 793.25 | 811.25 | 797.93 | 789.08 | 795.59 | 772.87 | 330.0 | 480.1 | — |
| WARP | standard | 808.86 | 804.78 | 811.63 | 817.51 | 810.25 | 791.10 | 328.5 | 481.5 | — |
| WARP | conservative | 769.83 | 771.31 | 786.71 | 789.66 | 779.01 | 692.72 | 332.0 | 483.3 | — |
| WARP | aggressive | 768.07 | 817.53 | 774.82 | 788.28 | 781.55 | 760.24 | 331.5 | 484.9 | — |
| direct 逆序复测 | 旧版 standard | 59.53 | 68.65 | 38.31 | 79.04 | 64.09 | 46.40 | 183.5 | 21.5 | 165.0 |
| direct 逆序复测 | conservative | 83.48 | 89.75 | 86.51 | 66.06 | 85.00 | 35.48 | 183.0 | 22.8 | 82.0 |

40 轮均通过脚本验收，每条连接都有正文交付，每个 10 秒窗口都有进展。**direct 高丢包单流**中，`conservative` 在种子 49、53、57 的首测和逆序复测中均快于旧版；种子 61 两次分别慢 17.1% 和 16.4%。合计 8 次同种子配对，吞吐变化的中位数为 **+18.0%**（首测 +2.8%，逆序复测 +35.5%）。保守档的最慢 10 秒吞吐中位数在两次对照中均低于旧版。旧版同一种子重复运行也有明显波动，例如种子 49 从 101.65 降至 59.53 Mbit/s。

**WARP 96 流**中，新版 `standard` 的吞吐中位数为 **810.25 Mbit/s**，旧版为 **795.59 Mbit/s**，按种子配对的变化中位数为 +1.8%。新版保守档和激进档分别为 779.01 和 781.55 Mbit/s。示例配置继续使用 `standard`；5% 随机丢包、开启 RACK 的单连接下载可选 `conservative`。这些结果覆盖本地模拟的 Linux 客户端，实际公网的突发丢包和接收端行为仍需单独测量。

### 交付采样与共享预约修复后的跨洋复测

同日沿用上述 WARP 96 流预设，关闭 RACK，双向各 90 ms 延迟、1% 丢包、1 Gbit/s 上限。各版本串行运行，出口使用 CPU 2–15，Go 并行度为 6。每轮预热 18 秒、测量 60 秒。下表为客户端 HTTP 正文的合计吞吐，单位 Mbit/s。每轮 96 条流均有交付。

| 算法 | 种子 | 修复前平均（`6d0e849`） | 修复后平均 | 修复前最慢 10 秒 | 修复后最慢 10 秒 |
|---|---:|---:|---:|---:|---:|
| BBR standard | 49 | 787.94 | 701.77 | 747.77 | 620.17 |
| BBR standard | 53 | 794.69 | 719.53 | 720.57 | 644.18 |
| Brutal，目标 520 Mbit/s | 49 | — | 520.76 | — | 519.82 |

BBR 在种子 49 先跑修复版，种子 53 先跑父提交。两组持续下载的平均吞吐分别下降 10.9% 和 9.5%。后续在进程内模拟中复现了这次回退：非 RACK 连接新增的 SACK 交付采样每个 ACK 都要从发送队列头部遍历，而且恢复期间拥塞窗口一直保持在模型目标，导致重传增加约 55%、每 MiB CPU 增加约 13%。修复后，遍历从上一次停下的位置继续，非 RACK 连接在快速恢复中采用 Linux BBRv1 的包守恒。模拟中 CPU、重传和吞吐都回到修复前水平；真实链路的复测结果待补。[定位与修复记录](docs/research/2026-12-11-bbr-regression/README.md)间歇传输的改进由可控时钟单独验证。在固定 100 ms RTT 下，带宽估计达到 1 MB/s 后连续 12 轮各交付 1 KB，三个档位均保留该估计并停留在 STARTUP。Brutal 通过平均 500 Mbit/s、最慢 10 秒 480 Mbit/s 的验收线。

### 包处理和协议检查

可用下列命令测量 TCP 校验和验证、接收缓冲区复制和应用读取这段路径的耗时与堆分配。

```sh
go test tailscale.com/wgengine/netstack/gro -run '^$' -bench '^BenchmarkTCPReceive$' -benchmem -cpu 1 -count 3
```

在同一台 Linux 出口服务器上交替运行优化前后的版本，1200 字节 TCP 载荷的中位耗时从 438 ns 降到 170 ns，每包堆分配从 1 次降到 0 次。评估实际出口服务时，还需同时记录完整下载期间的服务 CPU 时间、下载字节数和负载下的 RTT。

WARP 接收路径使用基于 quic-go v0.66.0 的本地版本。QUIC 接收队列接管解析器已复制的 DATAGRAM 载荷，开启 `warp.http3_receive_ring` 时，HTTP/3 流在收到首个数据报时分配环形队列。转发 goroutine 每次取出所有已就绪的数据报（最多 64 个）一起写入 WARP 侧 gVisor 栈，同一流的连续 TCP 段先经 GRO 合并。可单独测量这两段的每包耗时和分配量。

```sh
(cd third_party/quic-go && go test -run '^$' -cpu 1 -benchmem \
  -bench '^Benchmark(ParseEnqueueReceiveDatagram|StreamDatagramQueue)$' . ./http3)
```

Tailscale 发包、gVisor 收包和 MASQUE 前缀组装的拷贝优化、基准命令及结果见[单核验收记录](docs/single-core.md#减少数据路径上的暂存拷贝)。

`bash scripts/test-mvp.sh local` 构建程序并运行 Go 测试。已选中出口且启用 Tailscale DNS 的双栈 Linux 客户端可运行 `bash scripts/test-mvp.sh client`；需要支持 HTTP/3 的 curl、dig 和 ping。它会验证默认解析、双栈 HTTPS、显式 UDP/53、QUIC 拦截时的 TCP 回退和公网 echo。关闭 `policy.block_quic_443` 后，使用 `EXIT_BLOCK_QUIC_443=false bash scripts/test-mvp.sh client` 验证 HTTP/3 可用。直连测试设置 `EXIT_EGRESS=direct`，并用 `EXIT_DIRECT_IPV4` 和 `EXIT_DIRECT_IPV6` 指定宿主机的公网出口地址。测试 DNS-only 策略时可设置 `EXIT_UDP_POLICY=dns-only EXIT_ICMP=false`。示例中的 `logging.quiet_flows: true` 关闭逐流和 DNS 查询日志，保留节点启动与 WARP 会话状态。需要核对单条连接时，设为 `false` 并重启。按 TCP 四元组核对 BBR 日志与本地 tailscale0 抓包的用法见 `python3 scripts/verify-bbr-flow.py --help`。

本项目包含修改过的上游源码，每个依赖的上游版本和补丁列表见 [patches/README.md](patches/README.md)，`scripts/forks.sh verify` 检查 `third_party/` 与之一致。相应许可证见 [Tailscale](third_party/tailscale/LICENSE)、[gVisor](third_party/gvisor/LICENSE)、[wireguard-go](third_party/wireguard/LICENSE)、[usque](third_party/usque/LICENSE.md)、[quic-go](third_party/quic-go/LICENSE) 和 [CONNECT-IP](third_party/connect-ip-go/LICENSE)。
