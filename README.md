# warp2tailscale

一个单进程的 **Tailscale 出口节点（Exit Node）+ 内置 HTTP/SOCKS5 代理**。默认模式无需内核模块，在进程内用 gVisor 用户态 TCP 栈接管客户端流量，提供针对高延迟/高丢包链路优化的 **BBR** 与 **TCP Brutal** 拥塞控制。默认经宿主机网络**直接出站**，也可切换为内置 **Cloudflare WARP（MASQUE）** 出站。

通过配置文件顶层的 `mode` 选择工作模式，修改后重启生效。旧配置默认使用 `userspace`。工作模式与 `egress.mode`（出站方式）分别设置。

| 工作模式 | 配置示例 | 适用范围 |
|---|---|---|
| `userspace` | [config.example.yaml](config.example.yaml) | 默认用户态出口，支持 direct 和 WARP |
| `kernel` | [config.kernel.example.yaml](config.kernel.example.yaml) | [Linux 内核出口实验](docs/kernel-exit.md)，仅直连，支持双栈 TCP/UDP、DNS、ping 和 HTTP/SOCKS5 代理，默认全接口双栈监听、主动打洞，端口遵循控制面策略 |

内核模式需要用 `CGO_ENABLED=1 go build -o exitnode ./cmd/exitnode` 编译，并具备创建网络命名空间和配置网络的权限。透明 TCP、HTTP CONNECT 和 SOCKS5 CONNECT 默认使用普通 splice；可设 `kernel.io_uring: true` 使用 io_uring 就绪通知和非阻塞 splice，不可用时自动回退。`kernel.nat` 让内核转发 UDP 和 ping，会在宿主机创建 veth、直连路由和独立的 nftables 表，详见[配置与权限](docs/kernel-exit.md)。

```text
Tailscale 客户端 ⇄ WireGuard ⇄ warp2tailscale (tsnet + gVisor BBR/Brutal + RACK)
                                   ├─ egress: direct ──► 宿主机网络直接出站（默认）──► 公网
                                   └─ egress: warp   ──► 内置 WARP (MASQUE HTTP/3) ──► 公网
                                   └─ proxy: :1080   ──► Tailnet 内单端口 HTTP/SOCKS5 代理
```

---

## 这个应用解决什么问题？

使用原版 Tailscale Exit Node 访问海外公网时，经常会遇到三个痛点：

1. **跨洋高延迟 + 晚高峰丢包导致速度骤降**
   原版 Exit Node 直接转发内核数据包，端到端 TCP 在 150–250ms 延迟和 5%–15% 丢包下很容易反复降速甚至卡死。`warp2tailscale` 在出口节点内终结客户端侧 TCP，用独立优化的用户态 **BBR（三档）**、**TCP Brutal** 和 **RACK 丢包恢复**（默认开启）直接向客户端发包，无需给 VPS 换内核或装内核模块。
2. **想给 Tailscale 出口套 Cloudflare WARP，但不想折腾宿主机网络**
   在 VPS 上装 `warp-cli` 或手动配策略路由容易把 SSH 搞断，还会影响宿主机上的其他服务。`warp2tailscale` 内置了纯用户态的 WARP MASQUE 客户端，只对 Tailscale 出口流量生效，不碰宿主机路由表。
3. **不想切全局 Exit Node，或想按场景控制速度**
   启用内置单端口代理（`:1080`）后，客户端无需切换全局出口节点，直接在应用里配置 HTTP / SOCKS5 代理即可；普通请求默认走 BBR，需要拉满下载时只需在代理凭据里填 `speed:80` 即可按需启用 Brutal。

## 哪些情况你会想要这个应用？

- **手里有多台电脑/手机/服务器，不想每台都折腾代理客户端**：所有设备只要装了官方 Tailscale 客户端，点一下选中 Exit Node 就能全局走出口，省去逐台配置和维护代理软件的麻烦；但原版 Tailscale 内置的出口服务无法针对跨洋弱网优化拥塞控制、很难跑出高速，`warp2tailscale` 直接在服务端用用户态 BBR / TCP Brutal + RACK 补齐了这块短板，**客户端零改动即可高速访问**。
- **跨洋/弱网环境下 Tailscale 出口速度不理想**：家里或公司连海外 VPS 晚高峰丢包严重、看视频缓冲或下载跑不满带宽，希望在不改动客户端的前提下显著提升吞吐并降低负载延迟。
- **VPS 出口 IP 被风控或缺少 IPv6**：希望把 Tailscale 出口流量自动套一层 Cloudflare WARP（获得双栈与 WARP 出口 IP），同时保持 VPS 本身网络干净。
- **轻量 VPS / 容器环境无法加载内核模块**：宿主机不能编译或加载 `tcp-brutal` 等内核模块，或者只想放一个静态二进制文件跑起来。
- **多设备共享同一台出口节点**：需要按**服务器总上行**和**单设备下行**做真实线路速率限制（自动计入 WireGuard 封装和重传），防止单个设备或代理请求把 VPS 带宽打满。
- **按应用分流**：希望浏览器、下载工具、终端命令直接走 Tailnet 内的 HTTP / SOCKS5 代理，同时保留本地默认路由。

---

## 快速开始

### 一键安装（推荐）

在 Linux（amd64 / arm64，systemd）VPS 上以 root 运行，脚本会下载最新 Release 并校验 SHA256，生成直连模式配置，安装 systemd 服务并完成 Tailnet 登录：

```bash
curl -fsSL https://raw.githubusercontent.com/mzdluo123/warp2tailscale/main/scripts/install.sh \
  | sudo bash -s -- --hostname my-exit --authkey tskey-auth-xxxx
```

- 省略 `--authkey` 时脚本会在终端提示输入；登录成功后 Auth Key 会从磁盘删除，设备身份保存在 `/var/lib/warp2tailscale`。
- 重复运行即升级：只替换二进制并重启，保留已有配置和设备身份；`--version v0.2.0` 安装指定版本。v0.2.0 调整了配置结构，从 v0.1.0 升级时脚本会拒绝旧配置，请按 [config.example.yaml](config.example.yaml) 迁移或删除后重新生成。
- 默认对 Exit Node 和代理流量使用 Brutal，单设备 80 Mbps：`--brutal-mbps N` 修改速率，`--cc bbr` 改用 BBR。
- 默认开启 Tailnet 内 `:1080` 代理，`--no-proxy` 关闭；`--egress warp --usque ./usque` 改用 WARP 出站（需先获取 `usque`，见下文）。
- 完整参数见 `install.sh --help`。安装后在 Tailscale 管理后台批准 Exit Node 权限即可使用（见[第 4 步](#第-4-步在客户端使用)）。

需要手动部署时，按以下步骤操作。

### 第 1 步：获取程序

#### 方式 A：直接下载预编译版本（推荐）

前往 [Releases](https://github.com/mzdluo123/warp2tailscale/releases) 下载对应架构的 `exitnode`（`linux-amd64` / `linux-arm64`）。如果使用 WARP 模式，还需要按方式 B 构建 `usque` 用于首次注册。

```bash
chmod +x exitnode
```

#### 方式 B：从源码构建

需要 Go 1.27.5 或更新版本：

```bash
git clone https://github.com/mzdluo123/warp2tailscale.git
cd warp2tailscale
mkdir -p bin
CGO_ENABLED=0 go build -trimpath -o bin/exitnode ./cmd/exitnode

# 仅 WARP 模式需要构建 usque 用于首次注册
(cd third_party/usque && CGO_ENABLED=0 go build -trimpath -o ../../bin/usque .)
```

### 第 2 步：准备配置文件

创建状态目录：

```bash
install -d -m 700 state/tsnet state/warp
```

默认推荐使用宿主机直连（`direct`）出口；只有需要 WARP 出口 IP 时才改用方案 2。保存为 `config.yaml`（完整可选项见 [config.example.yaml](config.example.yaml)）：

#### 方案 1：宿主机直连模式（`direct`，默认推荐）

不需要注册 WARP，出口 IP 即 VPS 公网 IP。`egress` 段可省略：

```yaml
tailscale:
  hostname: my-exit
  port: 0
  state_dir: ./state/tsnet
egress:
  mode: direct
congestion:
  type: brutal
  bbr:
    profile: standard
  brutal:
    server_upload_mbps: 1000  # 整台 VPS 上行
    client_download_mbps: 80  # 单台设备下行
tcp:
  rack_loss_detection: true
  send_buffer_bytes: 16777216
  receive_buffer_bytes: 4194304
policy:
  udp: all
  block_quic_443: true
  icmp: true
proxy:
  enabled: true
  listen: ":1080"
  congestion: brutal  # 不带凭据的请求；速率默认取 client_download_mbps
  max_brutal_mbps: 1000
logging:
  quiet_flows: true
runtime:
  max_procs: 1
  udp_gso: true
```

#### 方案 2：Cloudflare WARP 模式（`warp`，可选）

适合 VPS 出口 IP 被风控或缺少 IPv6 的情况。先用 `usque` 完成一次 WARP 注册（按提示接受 Cloudflare 条款）：

```bash
(umask 077 && ./usque -c state/warp/config.json register)
chmod 600 state/warp/config.json
```

然后在方案 1 的 `config.yaml` 中将 `egress.mode` 改为 `warp`，并加上 `egress.warp` 配置段：

```yaml
egress:
  mode: warp
  warp:
    config_path: ./state/warp/config.json
```

### 第 3 步：启动并加入 Tailnet

准备一个 Tailscale Auth Key，首次运行后会把设备身份保存在 `state/tsnet` 中，后续重启无需再传 `TS_AUTHKEY`：

```bash
read -rsp 'Tailscale auth key: ' tskey && echo
TS_AUTHKEY="$tskey" ./exitnode -config config.yaml
```

> 如果启用 `policy.icmp: true` 且以非 root 用户运行，需确保系统 `net.ipv4.ping_group_range` 包含该用户的组 ID；否则可将 `policy.icmp` 设为 `false`。

### 第 4 步：在客户端使用

1. **作为 Tailscale Exit Node 使用**：
   在 Tailscale 管理后台批准 `my-exit` 的 Exit Node 权限，随后在任意客户端（Windows / macOS / Linux / iOS / Android）选中该出口节点并启用 Tailscale DNS。

   验证出口与 DNS：
   ```bash
   curl --noproxy '*' -fsS https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|warp)='
   dig @100.100.100.100 example.com AAAA
   ```
   WARP 模式下应看到 `warp=on` 或 `warp=plus`；直连模式下 `ip=` 应为宿主机公网 IP。

2. **作为 Tailnet 内 HTTP / SOCKS5 代理使用**（无需切换系统 Exit Node）：
   同一个端口（默认 `:1080`）同时支持明文 HTTP（含 HTTP/1.1 Keep-Alive）、HTTP CONNECT 和 SOCKS5（含 UDP ASSOCIATE）：

   ```bash
   # 默认免认证：使用 proxy.congestion（未设置时为 BBR）
   curl --proxy http://my-exit:1080 https://example.com/
   curl --proxy socks5h://my-exit:1080 https://example.com/

   # 按需开启 Brutal：用户名固定为 speed，密码为目标速率（单位默认 Mbps，支持 k/m/g 后缀）
   curl --proxy http://speed:80@my-exit:1080 https://example.com/
   curl --proxy socks5h://speed:100@my-exit:1080 https://example.com/
   ```

### 生产环境常驻部署（systemd）

[一键安装脚本](scripts/install.sh) 会自动完成以下步骤；手动部署时可直接使用仓库提供的 [deploy/warp2tailscale.service](deploy/warp2tailscale.service)：

- 二进制路径：`/opt/warp2tailscale/exitnode`
- 配置文件：`/etc/warp2tailscale/config.yaml`
- 工作目录与状态目录：`/var/lib/warp2tailscale`（相对路径 `./state/...` 以此为基准）
- 运行用户：`warp2tailscale`（需先创建；配置文件须对该用户的组可读）

```bash
# 1. 创建运行用户、安装程序与配置
sudo useradd --system --home-dir /var/lib/warp2tailscale --shell /usr/sbin/nologin warp2tailscale
sudo install -d -m 755 /opt/warp2tailscale /etc/warp2tailscale
sudo install -m 755 exitnode /opt/warp2tailscale/exitnode
sudo install -m 640 -o root -g warp2tailscale config.yaml /etc/warp2tailscale/config.yaml
sudo install -d -m 700 -o warp2tailscale -g warp2tailscale \
  /var/lib/warp2tailscale /var/lib/warp2tailscale/state /var/lib/warp2tailscale/state/tsnet
sudo install -m 644 deploy/warp2tailscale.service /etc/systemd/system/warp2tailscale.service

# 2. 允许非 root 用户发送 ICMP（policy.icmp: true 时需要），并放宽 UDP 缓冲上限
gid=$(getent group warp2tailscale | cut -d: -f3)
printf 'net.ipv4.ping_group_range = 0 %s\nnet.core.rmem_max = 7500000\nnet.core.wmem_max = 7500000\n' "$gid" \
  | sudo tee /etc/sysctl.d/90-warp2tailscale.conf
sudo sysctl -p /etc/sysctl.d/90-warp2tailscale.conf

# 3. 首次登录 Tailnet：看到 "advertised exit routes" 后按 Ctrl-C 退出，设备身份已保存
read -rsp 'Tailscale auth key: ' tskey && echo
(cd /var/lib/warp2tailscale && sudo -u warp2tailscale env TS_AUTHKEY="$tskey" \
  /opt/warp2tailscale/exitnode -config /etc/warp2tailscale/config.yaml)

# 4. 启动常驻服务
sudo systemctl daemon-reload
sudo systemctl enable --now warp2tailscale
```

使用 WARP 模式时，在第 3 步之前把注册好的凭据放入状态目录：

```bash
sudo install -d -m 700 -o warp2tailscale -g warp2tailscale /var/lib/warp2tailscale/state/warp
sudo install -m 600 -o warp2tailscale -g warp2tailscale state/warp/config.json /var/lib/warp2tailscale/state/warp/config.json
```

---

## 核心特性与常用配置

### 协议与网络能力

| 能力 | `warp` 模式 | `direct` 模式 |
|---|---|---|
| 公网 IPv4 / IPv6 TCP | 经 WARP 用户态网络栈出站 | 经宿主机 TCP socket 直连 |
| 公网 IPv4 / IPv6 UDP | WARP 内存栈做 NAT | 按流使用宿主机 UDP socket |
| 出口 DNS & 代理 DNS | 共用带缓存（默认 4096 条，支持否定缓存）的 TCP 复用解析器（RFC 7766），默认上游 Cloudflare DNS | 同左 |
| 公网 ICMP | 支持 echo 及流关联 ICMP 错误（超时/不可达/MTU） | 支持 echo |
| 拦截 UDP/443 QUIC | 默认开启（`policy.block_quic_443: true`），引导浏览器回退到受 BBR/Brutal 加速的 TCP；不影响 WARP 自身隧道 | 同左 |
| 代理协议 | 单端口支持 HTTP/1.1 Keep-Alive、HTTP CONNECT、SOCKS5（TCP + UDP ASSOCIATE），TCP 目标采用 Happy Eyeballs（RFC 8305） | 同左 |

### 拥塞控制与 Brutal 调速

- **BBR 三档**（`congestion.bbr.profile`）：`conservative`（高丢包单流更稳）、`standard`（默认）、`aggressive`，参考 Hysteria 2 的增益参数并在用户态 gVisor 栈实现交付采样与间歇传输保活。
- **TCP Brutal**：
  - 既可通过 `congestion.type: brutal` 对所有 Exit Node 流量生效，也可通过 `proxy.congestion: brutal` 让不带凭据的代理请求默认使用；代理凭据 `speed:<速率>` 总是按连接启用指定速率。
  - **按真实线路容量限速**：推荐设置 `congestion.brutal.server_upload_mbps`（整台 VPS 的总上行上限）和 `congestion.brutal.client_download_mbps`（单台设备的总下行上限）。发送端会自动计入 TCP/IP、WireGuard 封装和重传开销，同一设备多条连接共享预算，避免超发打爆线路。
  - **代理副本策略**（`proxy.brutal_copy_mode`）：支持 `none`（默认，1 发 1 重传）、`repair`（仅重传双发）、`redundant`（全程双发）。

### 尾部副本（`tcp.tail_copies`，默认关闭）

一个响应的最后几个包丢了，后面没有数据能触发快速重传，客户端要多等两个以上往返。开启后，发送队列排空 `delay` 时，把末尾尚未确认的包再发一次。

- **只对丢包的设备生效**：同一设备的所有连接共用一个丢包估计。最近样本不少于 100 个包、其中至少丢 5 个，且估计高于 2% 时启用；低于 1%，或衰减后的样本不足 50 个包时关闭。样本每分钟减半，设备断开 10 分钟后清除。
- **估计误差**：小响应的估计与实际丢包率接近；大流量下载时略偏高（本地模拟中 0.5% 丢包估为约 0.6%，1% 估为约 1.5%，3% 估为约 4%）。接收缓冲不足而丢弃的乱序包也会算作丢包。
- **重丢包时的第二份副本**（`max_copies: 2`，默认 `1`）：估计达到 10% 后，对仍未确认的包隔 `delay` 再发一份，低于 7% 时停止。本地模拟 15% 丢包时，3.6 KB 响应的慢请求从约 7% 降到约 1.5%，流量从约 2.1 倍增到约 3 倍。
- **拥塞保护**：副本只对随机丢包有用；线路已满时，副本会造成更多丢包。因此启用后会定期暂停副本约 1–4 秒，比较有无副本时的丢包率（首次在 20 秒后，之后逐渐拉长到 5 分钟一次；丢包比启用前明显升高时提前进行）。若副本使丢包明显增加，就停发 1 分钟，再次发生则加倍，最长 16 分钟。丢包集中成串时偶尔会误停。
- **速率上限**（`max_mbps_per_peer`，默认 `10`）：一台设备所有连接的副本合计不超过此速率，超出的副本直接放弃。
- **先观察再启用**（`observe_only: true`）：照常估计丢包并统计本应发送的副本数（日志中的 `skipped`），但不发送。此模式不能判断副本是否会造成拥塞。
- **适用范围**：按实际传输大小计，约 12 KB（10 个包）以内的响应收益最大，24 KB 仍有明显收益，100 KB 以上基本没有。间隔短于一个往返的持续小包流（如每 50 毫秒一条消息）额度很快用完，基本没有收益。
- **代价**：启用期间，几 KB 的小响应流量约翻倍；连续大流量下载只在末尾多发至多 `max_packets` 个包（不论包大小，每个包都计 1 个）。副本计入 Brutal 和 BBR 的发送预算。
- **不影响代理副本策略**：`repair` 和 `redundant` 连接不发尾部副本，也不参与丢包估计。客户端未协商 SACK 时同样不发。
- **日志**：开启后，有流量的设备约每分钟输出一行累计值（不受 `logging.quiet_flows` 影响）。`est_loss` 是当前估计，`copies` 是副本包数，`skipped` 是因观察模式或速率上限而未发的副本数，`repaired` 是由副本补上的丢包数，`switches` 是因丢包率变化而启停的次数，`congested` 是判定副本造成拥塞的次数。`state` 为 `off`（未启用）、`on`、`paused`（暂停对照中）、`congested`（因拥塞停发）或 `observe`（只统计）：

  ```text
  tail_copies device="nXXXX" state=on est_loss=14.80% sample=2310 packets=6120 lost=905 copies=5875 skipped=0 repaired=760 switches=1 congested=0
  ```

  `quiet_flows: false` 时，每条 TCP 连接结束的日志还带有该连接的 `tail_copies`、`tail_repaired`，以及所属设备的估计丢包率和状态。

### 常用配置项速查

| 配置项 | 说明 | 默认值 |
|---|---|---|
| `egress.mode` | 出站模式：`direct` 或 `warp` | `direct` |
| `congestion.type` | Exit Node 全局拥塞控制：`bbr` / `cubic` / `reno` / `brutal` | `bbr` |
| `egress.warp.config_path` | WARP 凭据路径（仅 `warp` 模式） | — |
| `egress.warp.receive_queue_datagrams` | WARP 入站数据报接收队列深度（32–65536，`0` 使用 1024） | `1024` |
| `congestion.bbr.profile` | BBR 档位：`conservative` / `standard` / `aggressive` | `standard` |
| `congestion.bbr.max_pacing_mbps` | 单个 TCP 发送端的 BBR 发送速率上限（Mbps），`0` 由 BBR 估算 | `0` |
| `congestion.brutal.server_upload_mbps` | 本机所有 Brutal 下载共享的上行总上限（Mbps），`0` 不限 | `0` |
| `congestion.brutal.client_download_mbps` | 单台设备所有 Brutal 下载共享的下行上限（Mbps），`0` 不限；也是 Exit Node 与代理默认的 Brutal 速率 | `0` |
| `congestion.brutal.cwnd_gain` | Brutal 窗口增益（0.5–8.0，步长 0.1），Exit Node 与代理共用 | `2.0` |
| `tcp.rack_loss_detection` | 客户端侧 TCP 启用 RACK 丢包检测（高抖动/丢包下大幅减少无效重传） | `true` |
| `tcp.send_buffer_bytes` / `receive_buffer_bytes` | 每连接 TCP 缓冲（字节，4096–67108864；低内存 VPS 建议 16 MiB / 4 MiB） | `8388608` / `4194304` |
| `tcp.client_send_buffer_bytes` | 仅覆盖 Tailscale 侧（客户端下载方向）的发送缓冲，`0` 继承 `send_buffer_bytes` | `0` |
| `tcp.idle_timeout` | 中继 TCP 双向无数据空闲超时 | `1h` |
| `tcp.tail_copies.enabled` | 对丢包设备重发响应末尾的包，减少小请求卡顿（仅用户态模式） | `false` |
| `tcp.tail_copies.delay` | 副本与原包的间隔（1ms–100ms） | `15ms` |
| `tcp.tail_copies.max_packets` | 每个响应最多复制的包数（1–256） | `10` |
| `tcp.tail_copies.share_percent` | 持续发送的流按新数据量补充的副本额度（0–100，%） | `5` |
| `tcp.tail_copies.max_copies` | 每个包最多复制几次（1–3）；第二份起仅用于估计丢包达到 10% 的设备 | `1` |
| `tcp.tail_copies.max_mbps_per_peer` | 单台设备所有连接的副本速率上限（Mbps），`0` 不限 | `10` |
| `tcp.tail_copies.observe_only` | 只估计丢包并统计副本数，不实际发送 | `false` |
| `policy.block_quic_443` | 拦截发往公网 UDP/443 的 QUIC，促使客户端回退 TCP | `true` |
| `runtime.max_procs` | Go 逻辑处理器数（`0` 跟随宿主机/容器） | `1` |
| `runtime.udp_gso` | 启用 WireGuard 和 MASQUE 的 UDP GSO 分段卸载 | `true` |
| `proxy.enabled` / `proxy.listen` | 启用 Tailnet 内单端口 HTTP/SOCKS5 代理 | `false` / `:1080` |
| `proxy.congestion` | 未携带 `speed:<速率>` 凭据的代理请求所用拥塞控制：`bbr` / `cubic` / `reno` / `brutal` | `bbr` |
| `proxy.brutal_mbps` | `proxy.congestion: brutal` 时的速率（Mbps），与 `speed:<速率>` 共享单设备预算；`0` 依次使用 `congestion.brutal.target_mbps_per_peer`、`client_download_mbps` | `0` |
| `proxy.max_brutal_mbps` / `max_brutal_mbps_per_peer` | 代理单次申请与单设备总 Brutal 速率上限（Mbps） | 不限 |
| `proxy.udp_idle_timeout` | SOCKS5 UDP ASSOCIATE 空闲超时 | `5m` |
| `logging.quiet_flows` | 关闭逐流日志（排障时设为 `false` 可查看 BBR/Brutal 指标） | `true` |

---

## 深入文档与基准测试

如果你关心单核性能、跨洋丢包链路模拟、BBR/Brutal 调优原理或底层补丁细节，可参考仓库内的详细记录：

- [config.example.yaml](config.example.yaml)：带注释的完整配置模板
- [docs/single-core.md](docs/single-core.md)：单核/双核吞吐与延迟验收记录、WARP 接收队列与 GRO 优化
- [docs/tcp-brutal.md](docs/tcp-brutal.md)：TCP Brutal 本地跨太平洋链路模拟与复测方法
- [docs/research/](docs/research/)：高丢包恢复、副本策略、BBR 回退定位与修复记录
- [patches/README.md](patches/README.md)：本地维护的上游依赖版本与补丁清单（可用 `bash scripts/forks.sh verify` 校验一致性）

## 开发与测试

```bash
# 本地构建并运行单元测试
bash scripts/test-mvp.sh local

# 校验 third_party/ 与 patches/ 一致性
bash scripts/forks.sh verify
```

## 开源依赖与许可证

本项目包含修改后的上游依赖源码，详见 [patches/README.md](patches/README.md) 及各依赖许可证：[Tailscale](third_party/tailscale/LICENSE)、[gVisor](third_party/gvisor/LICENSE)、[wireguard-go](third_party/wireguard/LICENSE)、[usque](third_party/usque/LICENSE.md)、[quic-go](third_party/quic-go/LICENSE)、[CONNECT-IP](third_party/connect-ip-go/LICENSE)。用户态 Brutal 控制器依据 [TCP Brutal v2.0.1](https://github.com/HyNetworks/tcp-brutal/tree/d2397ff8bca04a29fd2de01cf7d2d4b825224de8) 的公开算法独立实现。
