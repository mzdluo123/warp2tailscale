# Linux 内核出口实验

`cmd/exitnode` 通过 YAML 顶层 `mode: kernel` 选择 Linux 内核出口。它让官方客户端通过直连 UDP 使用 Linux WireGuard，在出口本机终结 IPv4 TCP，再连接公网目的地址。省略 `mode` 或设为 `userspace` 时沿用原有出口。更改后需要重启。

**仅用于受控测试。** Tailscale 以 IPv4 和 IPv6 两条默认路由标识出口，客户端选中节点后会把两类流量都交给它。目前只处理 IPv4 TCP。UDP、ICMP、IPv6 和 PeerAPI DNS 没有实现，日常浏览可能因解析失败而中断。测试时使用独立客户端和已知 IPv4 地址，结束后取消选择该出口。暂不支持 WARP、代理、限速、Brutal、双发、DERP 中继和 Tailnet Lock。

## 数据路径

```text
客户端 ── UDP ──► 宿主机 WireGuard UDP socket ──► 私有 netns 中的 wg0
             └─► Raw IP socket 处理 disco                  │
                                                    nft TPROXY
                                                         │
公网目的地址 ◄── 宿主机出站 TCP ◄── splice ◄── 内核 TCP 透明监听
```

- Go 控制客户端注册独立节点，发布本地 IPv4 和实际 UDP 端口，订阅网络映射。该节点使用标准 Linux WireGuard，不具备 Tailscale 的混合后量子握手能力。控制库仅为此类新节点报告对应的协议能力。普通 tsnet 的注册保持原样。
- C 代码创建私有网络命名空间和带 `IP_TRANSPARENT` 的 TCP 监听器。专用 Go 线程在其中执行网络配置。外层创建 WireGuard 接口并指定目标命名空间，保留外层 UDP socket。策略路由、nft 规则和监听端口 15001 只存在于私有命名空间。退出时随命名空间回收。
- 仅在本机出口路由获批后同步对端。WireGuard 只接受每个设备自己的 Tailscale IPv4 /32。连接到达透明监听后，应用检查控制面 TCP 规则和项目的公网目的地址策略，通过后才在外层拨号。检查发生在 TCP 握手之后，不能作为防 SYN 洪泛机制。授权撤销或密钥变化时取消关联连接。控制流报错或自身密钥过期会退出，需要重启。
- 直接在两个 TCP socket 间使用 Go 的 `io.Copy`，允许 Linux 使用 splice。支持半关闭。每隔空闲超时的四分之一用 C 读取 TCP_INFO 字节计数，默认空闲超时一小时。BBR 或 CUBIC 设置在透明监听器上，不覆盖宿主机全局设置。
- 无需编译自定义内核模块。需要 Linux WireGuard、网络命名空间、策略路由、nftables TPROXY、所选 TCP 算法，以及 iproute2、wireguard-tools、nftables、Go 和 C 编译器。运行需要创建网络命名空间、配置网络和打开原始套接字的权限，示例在独立测试机上用 sudo 运行。

## 运行

从仓库根目录构建。把示例地址换成本机网卡上配置且客户端能直接访问的 IPv4。若防火墙只允许固定端口，使用 `tailscale.port` 指定已放行的 UDP 端口。默认值 0 由内核分配，实际端口见日志。

```bash
mkdir -p bin
CGO_ENABLED=1 go build -o bin/exitnode ./cmd/exitnode
cp -i config.kernel.example.yaml config.yaml
# 编辑 config.yaml，将 kernel.endpoint 改为本机公网 IPv4
sudo ./bin/exitnode -config config.yaml
```

按日志中的登录链接授权，也可通过进程环境提供 `TS_AUTHKEY`。管理员需要在控制面批准出口路由。身份文件默认写入 `./state/kernel.json`，权限 0600，包含私钥。使用独立的、受保护的目录，勿与其他节点共享身份。

两种模式共用 `tailscale.hostname`、`tailscale.port`、`tcp.idle_timeout` 和 `runtime.max_procs`。内核模式使用 `kernel.state_file`、`kernel.control` 和 `kernel.cc`（默认 bbr，可选 cubic），要求 `egress.mode: direct` 且 `proxy.enabled: false`。用户态的拥塞控制参数、DNS、缓冲区与转发策略不应用于内核模式。命令行 `-cc` 优先于配置文件。原有无 CGO 构建仅支持用户态，选择内核模式时会报错。现有安装脚本和非特权 systemd 服务不会自动配置内核模式所需权限。

仍可单独构建 `cmd/kernel-exit` 供测试脚本调用，它只接收命令行参数。只在本地测试控制面与 Linux 客户端上验证过，未接入真实账号或验证其他平台。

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

已知限制：本机使用 Linux 6.12.118 和原版 Linux 客户端 v1.106.4 时，原始 veth 模拟链路上的 16 流下载在预热后停传，关闭外层 veth 的 scatter-gather 也复现了。将路由器到客户端这一段换为独立 TUN 转包进程后，同一服务端完成 16 流下载。尚未定位原因或在跨机器环境验证，暂不建议替换生产出口。
