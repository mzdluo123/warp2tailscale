# Linux 内核出口实验

`cmd/exitnode` 通过 YAML 顶层 `mode: kernel` 选择 Linux 内核出口。它让官方客户端通过直连 UDP 使用 Linux WireGuard，在出口本机终结 IPv4 和 IPv6 TCP，再连接公网目的地址。省略 `mode` 或设为 `userspace` 时沿用原有出口。更改后需要重启。

**实验功能。** 仅支持 UDP 直连。客户端必须能访问配置的端点，UDP 被封锁时没有 DERP 回退。暂不支持 WARP、按线路容量限速、双发和 Tailnet Lock。Brutal 需要宿主机安装 tcp-brutal 内核模块，见下文。请先用独立客户端验证。

## 数据路径

```text
客户端 ── UDP ──► 宿主机 WireGuard UDP socket ──► 私有 netns 中的 wg0
             └─► BPF 筛选 disco 和 STUN                  │
                                                    nft TPROXY
                                                         │
公网目的地址 ◄── 宿主机出站 TCP ◄── splice ◄── 内核 TCP 透明监听
```

- Go 控制客户端注册独立节点，发布本地地址和发现的公网映射，订阅网络映射。该节点使用标准 Linux WireGuard，不具备 Tailscale 的混合后量子握手能力。控制库仅为此类新节点报告对应的协议能力。普通 tsnet 的注册保持原样。
- C 代码创建私有网络命名空间和带 `IP_TRANSPARENT` 的 TCP 监听器。专用 Go 线程在其中执行网络配置。外层创建 WireGuard 接口并指定目标命名空间，保留外层 UDP socket。默认配置下，策略路由、nft 规则和透明监听端口 TCP 15001、UDP 15002 只存在于私有命名空间。退出时随命名空间回收。
- 仅在对应地址族的出口路由获批后同步对端。WireGuard 只接受每个设备自己的 Tailscale IPv4 /32 或 IPv6 /128。连接到达透明监听后，应用检查控制面 TCP 规则和项目的公网目的地址策略，通过后才在外层拨号。检查发生在 TCP 握手之后，不能作为防 SYN 洪泛机制。授权撤销或密钥变化时取消关联连接。控制流报错或自身密钥过期会退出，需要重启。
- 默认在两个 TCP socket 间使用 Go 的 `io.Copy`，允许 Linux 使用 splice。支持半关闭。普通 splice 路径每隔空闲超时的四分之一用 C 读取 TCP_INFO 字节计数，默认空闲超时一小时。BBR 或 CUBIC 设置在透明监听器上，不覆盖宿主机全局设置。
- 无需编译自定义内核模块。需要 Linux WireGuard、网络命名空间、策略路由、nftables TPROXY、所选 TCP 算法，以及 iproute2、wireguard-tools、nftables、Go 和 C 编译器。运行需要创建网络命名空间、配置网络和打开原始套接字的权限，示例在独立测试机上用 sudo 运行。

## 直连发现和端口轮换

内核模式默认配置如下。

```yaml
tailscale:
  port: 0
kernel:
  endpoint: auto
  hole_punch: true
  port_rotation: 0s
```

- WireGuard 和发现服务在所有接口上共用同一个 UDP 端口，支持 IPv4 和系统已启用的 IPv6。代理端口仍只面向 Tailnet。每 25 秒更新本机候选地址，排除回环、链路本地、Tailscale 地址和本程序的 NAT 接口。局域网、ULA 和其他虚拟网卡地址可能通过控制面分享给对端。`endpoint` 留空或填 `auto` 均可。填写单个 IP 会额外公布该地址，不能限制绑定接口。
- 发现服务优先加载 eBPF socket filter，失败时回退到 classic BPF。可在启动日志中查看 `discovery=`。过滤器只将当前端口的 disco 和 STUN 响应候选包送到 Go。WireGuard 数据包由内核处理。
- Go 对已授权对端的 disco Ping 解密并回复 Pong，按收到请求的本地地址选择回复源 IP。开启主动探测时，还会向控制面提供的对端公网候选地址发送加密 Ping，并通过 DERP 地图中的数字 IP 发出 STUN 请求。响应须匹配请求来源、事务 ID、地址族和 10 秒时间窗。公网映射 90 秒未刷新就停止公布。每轮最多探测 256 个对端地址，每个对端最多 4 个，每个地址族最多 2 个 STUN 服务器。`hole_punch: false` 关闭主动探测，保留 Ping 应答。
- 默认关闭定时轮换。`tailscale.port: 0` 让 Linux WireGuard 自动分配 UDP 端口。非零值指定首选端口，启动时绑定失败则尝试自动分配。
- 控制面向本节点下发 [`randomize-client-port`](https://tailscale.com/docs/reference/syntax/policy-file) 时，自动分配优先于本地指定的端口。策略撤销后重新尝试绑定本地指定的端口。重复下发相同策略不会触发换端口。若防火墙或端口映射只允许单个端口，请同时确认该策略未应用到本节点。
- `kernel.port_rotation` 是额外的本地选项，仅在 `tailscale.port: 0` 时生效。显式设置 `6h` 可恢复每 6 小时轮换，非零周期至少 10 秒。旧配置若已写明 `6h`，请改为 `0s` 或删除该项以使用新默认值。
- 轮换保留 wg0、节点密钥和对端配置。发布失败会尝试恢复原端口。新旧 WireGuard 端口不同时收包，控制面同步和 NAT 重新建映射期间可能短暂断流。静态端口转发环境建议固定端口。
- 仅实现部分 Tailscale 直连发现，未实现 DERP 中继、经 DERP 的 CallMeMaybe 协调或路由器端口映射。对称 NAT、严格防火墙和禁用 UDP 的网络仍可能无法直连。

## TCP Brutal

`kernel.cc: brutal` 让客户端方向的 TCP 使用 [tcp-brutal](https://github.com/HyNetworks/tcp-brutal) 内核模块，需要 v2 及以上版本（支持分组）。先在宿主机安装并加载模块，确认 `cat /proc/sys/net/ipv4/tcp_available_congestion_control` 含 `brutal`。

```yaml
kernel:
  cc: brutal
congestion:
  brutal:
    client_download_mbps: 80  # 单台设备的总速率
    cwnd_gain: 2.0            # 可选，默认 2.0
```

- 速率取 `congestion.brutal.target_mbps_per_peer`，未设置时取 `client_download_mbps`。按设备节点密钥分组，同一设备的 IPv4、IPv6 透明 TCP、代理和 PeerAPI DNS 连接共享这个速率。
- 速率直接交给内核模块，不计入 WireGuard 封装开销，与用户态模式按线路计算的速率略有差别。不支持 `server_upload_mbps` 和代理的 `speed` 凭据。
- 透明监听器设为 brutal，连接建立后由程序设置速率和分组。设置失败（例如 v1 模块）时该连接改用 bbr，日志只提示一次。
- 模块的 `brutalctl` 目的地址规则对所有网络命名空间生效。若宿主机有覆盖客户端地址的 locked 规则（例如 `brutalctl add 0.0.0.0/0 75`），IPv4 客户端连接会加入该规则的分组并拒绝程序设置速率，此时按规则速率发送，日志提示一次。需要按设备限速时，再添加更具体的 nolock 规则，例如 `brutalctl add 100.64.0.0/10 75 nolock noroute`。

## TCP 转发与内核 NAT

TCP 默认使用普通 splice。启用 `kernel.io_uring` 后，io_uring 只通知 TCP 读写就绪，转发线程直接执行非阻塞 splice。UDP 和 ping 的 `kernel.nat` 可独立开启。以下配置合并到 `config.kernel.example.yaml` 已有的同名段中。

```yaml
kernel:
  io_uring: true
  nat: true
policy:
  udp: all
  icmp: true
```

| 流量 | 默认内核模式 | 开启两个开关后 |
|---|---|---|
| 透明 TCP、HTTP CONNECT、SOCKS5 CONNECT | 普通 splice | io_uring 就绪通知 + 非阻塞 splice |
| 透明 UDP、直接请求公网 DNS 的 UDP | Go 逐包收发 | nftables 与 conntrack |
| ICMP Echo | Go ping socket | 内核转发，本节点由内核应答 |
| 普通 HTTP 正向代理、SOCKS5 UDP、PeerAPI DNS | Go | Go |

**io_uring。** 代理先处理认证、解析、拨号与预读数据，再把两个原始 TCP socket 交给透明出口共用的转发逻辑。各连接共用一个 io_uring。持续传输时管道按需扩至 256 KiB、512 KiB 或 1 MiB，受系统限制时使用较小容量。最多保留 512 个管道，使用中和缓存的管道按内核实际容量合计不超过 32 MiB。预算用尽时排队等候；目标端写不动时暂停读取源端。该预算不包含 TCP 缓冲区或普通 splice 的管道，不是整机内存上限。内核不支持或安全策略禁止 io_uring 时，启动日志会提示并回退到普通 splice。首次使用时日志显示 `io_uring splice active`。

每个方向首次写阻塞时，若目标 RTT 至少 10 ms，后续单次预读最多 256 KiB，并尝试将尚未发送的数据控制在 512 KiB 左右。已发送但未确认的数据不受这个阈值限制。如果源端 RTT 不超过 1 ms 且接收缓冲已扩大到 512 KiB 以上，还会收紧该方向的接收缓冲，关闭它的自动增长。这些调整只作用于当前连接，不修改系统参数；较小的批次可能增加 CPU 开销。

**UDP 与 ping。** 宿主机的 `net.ipv4.ip_forward` 或 `net.ipv6.conf.all.forwarding` 为 0 时，程序启动时自动开启，并在自己的 nftables 表中只放行经 NAT veth 的转发，正常退出时恢复原值。开启 IPv6 转发前，原先 `accept_ra=1` 的接口改为 2，以免 IPv6 默认路由随路由通告过期，退出时一并恢复。已经开启的转发保持不变，由原有配置负责过滤。程序不覆盖现有防火墙的拒绝规则，宿主机防火墙也须允许 veth 转发。开启前先把要改的值和 NAT 表名写入身份文件旁的 `<state_file>.nat`。进程被强制终止或崩溃时，下次启动会据此恢复转发与 `accept_ra`、删除残留的表，日志显示 `cleaned up NAT state of a previous run`；期间被他人改过的值保持不变。仅在允许这类网络变化的机器上启用。

同一个 `kernel.state_file` 只能由一个运行中的实例使用。程序在登录控制面之前获取 `<state_file>.lock` 并恢复上次遗留的 NAT 状态，即使本次关闭了 NAT 也会恢复。清理失败时保留 `.nat` 记录；启动时若仍无法恢复，程序报错退出。请根据日志排除权限、系统配置或记录损坏等问题后重启，不要在运行时删除锁文件。

- 创建随机命名的 `w2` 前缀 veth、IPv4 链路本地 /30 和可选 IPv6 ULA /126 直连路由，以及同名宿主机 nftables 表。私有命名空间和宿主机分别做一次 masquerade。宿主机默认路由保持原样。正常退出清理接口和表，强制终止后残留的表在下次启动时删除。
- 只放行已授权设备和公网目的地。UDP 按控制面地址、协议和端口匹配，ping 遵循 Tailscale 的目标地址授权。授权变更时暂停转发并替换规则，回包也要符合当前授权。内核会话寿命与容量取决于两个命名空间的 conntrack 设置。
- `kernel.fullcone: true`（需 `kernel.nat`）时，设备 UDP 不再经两次 masquerade，改由 eBPF tc 程序做一层全锥形 NAT（RFC 4787 端点无关映射和过滤）：命名空间 uplink 出口把源地址改为宿主机公网地址和 `kernel.fullcone_ports`（默认 40000-49999）中的外部端口，宿主机 veth 入口直接从公网接口发出；公网接口入口把发往映射端口的任意来源 UDP 改回设备地址并送入命名空间。同一设备地址和端口对所有目的地使用同一外部端口，设备端口落在范围内且空闲时保持不变。映射双向空闲 `kernel.fullcone_timeout`（默认 5m，至少 30s）后回收，设备离开 Tailnet 时立即回收。这些 UDP 不经 conntrack，出站按控制面授权无状态匹配，入站不做过滤：任何远端都能向已建立的映射发包，按需开启。
  - 公网地址和接口取自到 1.1.1.1 与 2606:4700:4700::1111 的路由；IPv6 仅在同一接口有全局地址时启用。端口范围写入 `ip_local_reserved_ports`，启动时已被宿主机 UDP socket 占用的端口不分配，之后显式绑定该范围的宿主机服务不受保护。公网接口上的 tc 过滤器写入 `<state_file>.nat`，崩溃后下次启动删除。显式启用后初始化失败会退出。
  - 不支持：IPv4 分片和带 IPv6 扩展头的设备 UDP（丢弃）、发往本机公网地址的回环；范围用尽时新映射丢包。TCP、ping 及其他 UDP（如 QUIC 拦截转交 Go 的 UDP/443）仍走原路径。
- `policy.block_quic_443: true` 时，wg0 入口的 eBPF tc 程序丢弃发往 UDP/443 的 QUIC v1/v2 Initial、0-RTT 和 Handshake 包，判定与用户态一致，其余 UDP/443 留在 NAT 路径。启动日志 `quic=eBPF` 表示已加载；内核不支持时显示 `quic=userspace`，UDP/443 改由 Go 检查。IPv4 分片和带扩展头的 IPv6 包不检查，直接放行。`policy.udp: dns-only` 始终限制为目的端口 53。

## UDP、DNS、ping 与代理

- TCP 和 WireGuard 由 Linux 内核处理。关闭 NAT 时 UDP 由 nft TPROXY 交给 Go，按源和目的地址端口维护最多 4096 个会话，空闲 30 秒释放，回包保留原始源地址和端口。控制面规则和公网目的地址检查适用于透明出口。若客户端或密钥授权被撤销，对应会话关闭。
- `policy.udp: dns-only` 仅允许目的端口 53 的 UDP。`policy.block_quic_443` 默认开启，允许 HTTP/3 时请设为 false。两项也适用于 SOCKS5 UDP。透明 UDP 的 QUIC 拦截优先由 eBPF 在内核完成（见上文），关闭 NAT 时其余 UDP 仍由 Go 逐包转发。
- 客户端启用 Tailscale DNS 后可通过 PeerAPI 的 `/dns-query` 查询。出口 DNS 和代理解析共用 `dns.upstreams` 与 `dns.cache_entries`，通过 TCP 查询上游。客户端直接请求公网 DNS 服务器时仍按目的地址转发。Tailnet TCP 52525 保留给 PeerAPI。
- `policy.icmp: true` 支持 ICMPv4 和 ICMPv6 Echo。公网 ping 收到匹配的真实响应后才回复。走 Go 路径时，宿主机的 `net.ipv4.ping_group_range` 需包含进程所属的组，否则启动会报错。可用 `sysctl net.ipv4.ping_group_range` 和 `id -G` 检查。程序不会修改宿主机 sysctl。
- 将 `proxy.enabled` 设为 true 后，节点的两个 Tailnet 地址共用 `proxy.listen` 指定的端口（格式为 `:1080`）。支持 HTTP、CONNECT、SOCKS5 CONNECT 和 UDP ASSOCIATE。代理按节点监听端口检查 Tailnet ACL，能访问端口的设备可以通过代理访问允许的公网目标。请限制端口访问权限。无需代理密码，不支持 `speed` 凭据。UDP 关联超时使用 `proxy.udp_idle_timeout`。
- 例如客户端可运行 `curl -x http://100.64.0.1:1080 https://example.com` 或 `curl -x socks5h://100.64.0.1:1080 https://example.com`，把地址换成节点的 Tailnet IP。

## 运行

从仓库根目录构建。先检查云防火墙和主机的 UDP 入站规则。只允许单个端口时，在配置文件中把 `tailscale.port` 设为已放行的端口。

```bash
mkdir -p bin
CGO_ENABLED=1 go build -o bin/exitnode ./cmd/exitnode
cp -i config.kernel.example.yaml config.yaml
sudo ./bin/exitnode -config config.yaml
```

按日志中的登录链接授权，也可通过进程环境提供 `TS_AUTHKEY`。管理员需要在控制面批准出口路由。身份文件默认写入 `./state/kernel.json`，权限 0600，包含私钥。使用独立的、受保护的目录，勿与其他节点共享身份。

两种模式共用 `tailscale.hostname`、`tailscale.port`、`tcp.idle_timeout` 和 `runtime.max_procs`。内核模式使用 `kernel.state_file`、`kernel.control` 和 `kernel.cc`（默认 bbr，可选 cubic 或 brutal），要求 `egress.mode: direct`。除 brutal 的速率和 `cwnd_gain` 外，用户态的拥塞控制参数和缓冲区不应用于内核模式。命令行 `-cc` 优先于配置文件。原有无 CGO 构建仅支持用户态，选择内核模式时会报错。现有安装脚本和非特权 systemd 服务不会自动配置内核模式所需权限。

`cmd/exitnode` 可用 `-io-uring` 或 `-io-uring=false` 覆盖配置。仍可单独构建 `cmd/kernel-exit` 供测试脚本调用，可用命令行参数 `-io-uring`、`-nat`、`-endpoint`、`-hole-punch=false`、`-port`、`-port-rotation`，以及配合 `-cc brutal` 的 `-brutal-mbps` 和 `-brutal-gain`。只在本地测试控制面与 Linux 客户端上验证过，未接入真实账号或验证其他平台。

## 隔离测试

需要额外安装 ethtool、curl、ping、OpenSSL、Python 3，内核支持 TUN、veth 和 netem。以下命令使用仓库内的测试控制器和模拟源站，另行编译未修改的客户端。按机器实际情况选择可用 CPU，示例用 CPU 0。脚本通过 sudo 创建隔离网络，不需要真实登录。

```bash
d=$(mktemp -d)
go test -tags exitbench -c -o "$d/control" tailscale.com/tsnet
go build -tags exitbench -o "$d/w2-peer" ./scripts/warpbench
CGO_ENABLED=1 go build -o "$d/kernel-exit" ./cmd/kernel-exit
go mod download tailscale.com@v1.106.4
(cd "$(go env GOMODCACHE)/tailscale.com@v1.106.4" && go build -o "$d/" ./cmd/tailscale ./cmd/tailscaled)
W2_KERNEL_EXIT="$d/kernel-exit" W2_WARP_BIN_DIR="$d" W2_EGRESS=direct \
W2_ONE_WAY_MS=90 W2_LOSS_PERCENT=0 W2_WARMUP=6 W2_ORIGIN_TXQUEUE=10000 \
scripts/bench-tailscale-download.sh "$d/control" "$d" 0 8388608 1 49 10
```

内核模式跳过预先的 tailscale ping，先请求模拟源站，再核对客户端直连地址。脚本保留原有发送缓冲位置参数，内核模式使用系统缓冲设置。进程 CPU 和 RSS 不含独立内核工作线程和内核 socket 内存，不能用来估计单核 VPS 的总节省。性能比较应在独立客户端和真正限制 vCPU 的服务端上进行。

已知限制：本机使用 Linux 6.12.118 和原版 Linux 客户端 v1.106.4 时，原始 veth 模拟链路上的 16 流下载在预热后停传，关闭外层 veth 的 scatter-gather 也复现了。将路由器到客户端这一段换为独立 TUN 转包进程后，同一服务端完成 16 流下载。本次新增双栈测试时，40 ms RTT 无丢包单流也出现过停传，180 ms RTT 无丢包单流则完成了测试。尚未定位原因或在跨机器环境验证，暂不建议替换生产出口。

同一测试环境下，用主程序和临时 YAML 测试双栈 TCP、UDP、ping、客户端 DNS、PeerAPI DNS 及代理。脚本在独立挂载命名空间内为测试客户端提供临时 `/etc`，测试完成即退出。

```bash
CGO_ENABLED=1 go build -o "$d/exitnode" ./cmd/exitnode
W2_KERNEL_SMOKE=1 W2_KERNEL_EXIT="$d/exitnode" W2_WARP_BIN_DIR="$d" W2_EGRESS=direct \
W2_ONE_WAY_MS=10 W2_LOSS_PERCENT=0 \
scripts/bench-tailscale-download.sh "$d/control" "$d" 0 8388608 1 49 10
```

上述下载和功能测试均可加 `W2_KERNEL_IO_URING=true`。脚本会在探测源站后检查 `io_uring splice active` 日志，未实际启用则报错，避免把回退结果当成 io_uring 性能。

内核下载测试可加 `W2_KERNEL_BUFFERS=1`（需 `nsenter`、`ss`），每 0.5 秒采样出口两侧的 TCP 和管道。模拟 200 ms RTT、双向各 5% 丢包、16 流时，设置 `W2_ONE_WAY_MS=100 W2_LOSS_PERCENT=5`，并将命令末尾的 `1 49 10` 改为 `16 49 10`。`tcp` 是两侧 `ss -m` 的 `r+w` 合计；`origin_rx`、`peer_tx` 是其中的主要组成。`queues`、`unsent` 和 `pipe_data` 统计排队的数据字节，`pipe_capacity` 是容量而非占用，不能把这些值与 `tcp` 或 RSS 直接相加。采样峰值不包含采样间隔内的瞬时尖峰。

功能测试还可加 `W2_KERNEL_NAT=true`。加上 `W2_KERNEL_ROTATE=true` 可将周期缩短为 20 秒，换端口后再请求源站并检查客户端报告的直连地址。测试脚本只在隔离网络内打开转发。以下命令单独验证 io_uring 的跨网络命名空间转发、背压和半关闭，并在单核上比较两种转发方式：

```bash
CGO_ENABLED=1 go test -c -o "$d/relay.test" ./internal/kernelexit
sudo env W2_TEST_IO_URING=1 W2_TEST_IO_URING_NETNS=1 "$d/relay.test" -test.run '^TestIOUring$' -test.v
GOMAXPROCS=1 taskset -c 0 "$d/relay.test" -test.run '^$' -test.bench '^BenchmarkTCPRelay$' -test.benchtime=256x
```
