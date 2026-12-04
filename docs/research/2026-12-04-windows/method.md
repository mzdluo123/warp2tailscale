# Windows 单 TCP 复测方法

Windows 11 build 26300，原版 Tailscale，原生 Python 通过 HTTP CONNECT 连到 s2，再用 TLS 下载同一个镜像的 DVD ISO。CONNECT 指定源站 IPv4，TLS 使用镜像主机名并校验证书，HTTP 需返回 200、已知长度和未压缩的响应。正文直接读入内存。单个客户端串行下载，计时从建立连接前开始，包含握手和停顿。每 10 秒及最终截止时刻记录累计正文。系统代理和外部测速程序均未参与。Windows 的 TCP 自动接收窗口为 Normal，在每轮前以 Tailscale ping 确认 s2 公网 IPv4 端点。s2 的双路径复制配置指向另一台机器。测试流走一个 IPv4 直连，未使用纠错或中转。[下载器](../2026-12-03-tcp/download.py) · [上轮拓扑、抓包命令和判据](../2026-12-03-tcp/method.md)

## 版本与实验开关

最初六轮使用 s2 当时部署的 `c8887dc`，二进制 SHA-256 为 `efeadd316168e7d56f32eb2bfead05141ea1a57e485ef07093414a4c89de1404`，与本地带该 Git 修订信息的文件一致。两逻辑 CPU，RACK 开启，TCP 配置为 64 MiB 发送缓冲、4 MiB 接收缓冲。此处服务器的接收缓冲和 Windows 的接收缓冲属于不同的 socket。Brutal 各轮窗口增益为 2。

后续三次测试构建均基于 `0c6e51c`。第一版有逐段跟踪、提前判丢和按乱序区间数限制新数据的实验。第二版增加固定或自适应窗口、RTT 采样及发送速率上限。第三版增加边缘补洞和可复现的 IPv4 监听端口。发布的复测补丁合并三个版本的开关，用环境变量指定压力测试客户端。将补丁应用于独立检出目录即可构建。各实验分组和单次观测见逐轮数据。[实验补丁](study.patch) · [逐轮数据](trials.csv)

```sh
git apply /path/to/study.patch
go test ./internal/proxy gvisor.dev/gvisor/pkg/tcpip/transport/tcp
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o exitnode ./cmd/exitnode
```

测试进程的 `W2_GAP_TRACE` 指向其可写的私有目录，按客户端 TCP 源端口为每条实验流创建文件。`W2_STUDY_PORT` 可指定测试进程首选的 IPv4 UDP 端口，使用 `ss -lunp` 和客户端直连探测核对实际端口。`W2_STUDY_CLIENT_IP` 指定允许注入丢包的测试客户端 Tailnet IPv4。压力轮次在分段后、WireGuard 加密前，仅对该条代理下行 TCP 连接、至少 1,100 字节的 IPv4 包进行确定性伪随机抽样，每次传输的名义丢弃概率为 13%。每条流重新开始计数，重传也参与抽样。逐轮表列出符合条件和实际丢弃的包数。自然链路本身的丢失仍会叠加。所有模式均保留正常的重传超时回退。

| 代理实验用户名 | 改动 |
|---|---|
| `lab-base` | 启用观测的原有 Brutal 发送策略 |
| `lab-early` | 有至少 8 个区间时，对已落后于 RACK 前沿、经过最小 RTT 且有足够 SACK 判丢证据的首次发送段提早标记 |
| `lab-span` | 已有至少 24 个区间时，新发送的序号距累计 ACK 最多 320 MSS |
| `lab-both` | 叠加 early 和 span |
| `lab-w192/w320/w480/w768` | 从连接开始就按对应 MSS 数限制新数据的序号跨度 |
| `lab-auto` | 初始 384 MSS，有至少 5 个区间时根据已选择确认的跨度与区间数调整，范围 160–3,000 MSS |
| `lab-rtt` | 在一个 ACK 内按最近发送时间选 RACK RTT，并用无重传样本的平滑 RTT 计算 Brutal 窗口，两项同时开启 |
| `lab-edge` | 至少 42 个区间时优先修复累计 ACK 或已知 SACK 区间边缘 4 MSS 内的丢失段 |
| `lab-line` | 对含丢包补偿的载荷 pacing 再施加上限，按 70 Mbps 和每段 112 字节开销估算 |
| `standard` | 主分支合入的逐连接 BBR 默认选择 |

用户名改为 `stress-` 加同一模式名，即在指定客户端该次连接上注入丢包。连接密码形如 `40@2`。接收端四个短测仅对该次连接在 SYN 前选择默认选项、请求 4 MiB 的 `SO_RCVBUF`、启用 `TCP_TIMESTAMPS` 或两者同时启用。原版下载器适用于默认 socket 的全部自然链路轮次。每轮的 `samples.csv` 可据相邻读数还原各时段的有效吞吐。[Windows socket 时间戳选项](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-tcp-socket-options) · [分段读数](samples.csv)

## 两端观测与数值口径

- **正文 Mbps** 为 `8 × body_bytes / elapsed_s / 1e6`。出口 CPU 是 systemd 服务的 CPUUsageNSec 增量除以两次采样之间的墙钟时间，包含该服务的其他工作，100% 表示一个逻辑 CPU。Python CPU 单独按下载计时统计。空单元格表示该轮没有对应采样。TCP 的重传、RACK 判丢、DSACK 和 RTO 计数取该连接最后一次周期日志，可能漏掉结尾的事件。
- **外层未见率** 按接收者索引与 WireGuard 计数器匹配 s2 网卡和 Windows 物理网卡上的下行 IPv4 大包，统计口径为 1,100–1,500 字节。用客户端已收首尾大包裁掉采集边界。发送速率峰值取 10 秒桶中的匹配索引下行 IPv4 总字节，包含头部与重传。125 秒实验的峰值覆盖前 12 个桶。此量描述服务器发出的网络负载，客户端收到的加密流量和应用正文另计。线上自然丢失无法据此定位到某一台路由器。[计数器匹配与窗口计算](../2026-12-03-tcp/capture_stats.py)
- **区间** 是从该 TCP 连接历次 ACK 重建的连续 SACK 序号范围；累计 ACK 越过的范围随即删除。原有 512 项是发送方本地记分板容量。Windows ESTATS 启用返回错误 5，当次测量只能从接口上的报文推断反馈行为。[Windows ESTATS 字段与单位](https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_rec_rod_v0)
- **紧邻 ACK 分类** 要求载荷完全在接收窗口内、与已知 SACK 范围没有重叠，随后同流 ACK 前没有其他服务端段。若累计 ACK 越过该段，或任一新报告的块完整覆盖它，计为已确认。按段是否在队首、是否与某一已知区间相邻分组。此分类包含此前到过但未被 SACK 的字节。主表 `eligible_at48` 的判据更严格，只计从未到过、会形成独立新区间的段。[分类脚本](analyze_recovery.py)
- **补洞轨迹** 只选累计 ACK 停顿至少 200 ms、期间收到至少三个相同 ACK、捕获到覆盖最早缺失字节的段及随后推进 ACK 的事件。第二遍遍历接收抓包，查找该字节在形成队首缺口前的到达记录。服务端记录首次发送、RACK 从未标记转为标记丢失和每次实际发送。记录是 32 字节小端 `<QIIIIBBHI`，依次是 Unix 微秒、起始序号、载荷长度、SndUna、最大 SACK 右界、事件类型、发送次数、区间数、RACK RTT 毫秒。事件类型 1 表示判丢，2 表示发送。对每 250 个接收段抽一个校准点，只保留服务器恰好发送过一次的序号。以校准点的时间差估计两端时钟偏移加单程时延，使用第 5 百分位外加 3 ms 容差，取能解释到达时间的最近一次发送。发送次数是跨端匹配估计；判丢至发送的耗时在服务端同一时钟上计算。每项汇总按样本数、中位数、P90 排列。[逐流恢复统计](recovery.json)

```sh
python3 analyze_recovery.py windows-inner.pcap CLIENT_TCP_PORT --trace CLIENT_TCP_PORT.trace
```

原始包头可能带有内网地址与代理握手内容。仓库保留去除端点地址的派生数据、复测代码及采样读数。跨轮更换端口需要重启实验进程，客户端须重新建立直连。端口对照内的两轮 B 使用同一进程；涉及 A 与 B 的比较也包含重启和时段差异。第一轮 A 的下载期间还通过管理连接取回过一个约 4 MB 的历史发送轨迹。用反向重复及两端实际丢失率评估这些影响。

外层复算还按 s2 的实际 UDP 源端口隔离管理连接。在服务器抓包未预先限定 UDP 端口时，可用以下命令导出小体积的 Windows 接收计数器集合，并在 s2 上完成比对。这里假定服务器网卡和 Windows 网卡看到的服务端端口一致；若 NAT 转写了端口，两条命令分别使用各自抓包所见的端口。

```sh
python3 ../2026-12-03-tcp/capture_stats.py pack-rx rx.pcap --src-port PORT > rx.json
python3 ../2026-12-03-tcp/capture_stats.py outer tx.pcap rx.json --bitmap --src-port PORT --start UNIX_SECONDS
```

容量验收还按逐包时间戳计算任意滑动 10 秒中发出的 IPv4 总字节，乘 `8 / 10 / 1e6` 得 Mbps，覆盖固定分桶可能遗漏的峰值。在 `outer` 命令后添加 `--rolling-peak` 即可复算。若抓包队列时间戳局部倒退，按已经观察到的最近时间归入窗口。Windows Tailscale CPU 取两次 Win32_PerfRawData_PerfProc_Process 采样中 tailscaled 进程的累计处理器时间，核对两端采样的 PID 集合后除以该采样的墙钟间隔。50 Mbps 容量轮的吞吐与两端抓包完整，采样脚本在收尾时中断，该轮服务 CPU 留空。

正式版的两种请求可用同一下载器重放。在原生 Windows 的 PowerShell 中从仓库根目录执行，`$proxy` 为出口 Tailnet 地址加代理端口，`$origin` 为镜像 IPv4，`$mirror` 与 `$path` 为证书主机名和大文件路径。

```powershell
python docs/research/2026-12-03-tcp/download.py $proxy $origin $mirror $path speed 57 --seconds 125
python docs/research/2026-12-03-tcp/download.py $proxy $origin $mirror $path speed bbr --seconds 75
```

正式服务运行 `089b36f6157b1df2a49d1431c2ae5e3bd9f3e5ec`，构建时工作树干净，二进制 SHA-256 为 `5510de7c74aec8a1ca3c6650e717e101b841450a47edce6d46174b39b297de97`。服务重启后核对了进程实际执行文件、SHA-256、绑定端口和 Windows 探测端点。原服务二进制及 YAML 留有回退副本，验收完成后已撤销临时回退定时器。实验用 systemd 覆盖已清除。

两端证据已在工作区的私有 `evidence/tcp-2026-12-04/` 归档。16 轮包含 Windows 内层 TCP、Windows 外层接收、s2 外层发送三份包头文件，另有覆盖六条初筛流的接收抓包及六份发送端事件轨迹。TCP 载荷和加密载荷均已裁去，保留原始 IP 长度、TCP 选项与 WireGuard 接收者索引和计数器。用上面的分析脚本可直接读取 gzip 文件。公开仓库提供逐轮数据和文件校验值，原始网络端点留在私有证据目录。[归档 SHA-256](capture-sha256.txt)
