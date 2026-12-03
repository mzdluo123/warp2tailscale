# 复测方法

## 拓扑和实验变量

一条原版 Tailscale IPv4 直连，客户端主动连接 s2 的 Tailnet HTTP 代理。代理以 direct 模式连接同一 HTTPS 镜像。Python 直接创建 socket，验证源站证书和 HTTP 200，按实际读到的正文字节计数。Windows 与 Linux 依次下载，均使用同一脚本、同一 IPv4 源站 `129.97.134.71:443`、相同 TLS 主机名和 DVD ISO 路径。代理由命令行显式指定，系统 HTTP 代理与环境变量不参与。有效吞吐使用十进制 Mbps，计时包含 CONNECT、TLS 和响应头，采样线程在第 125 秒按墙钟截取读数。读取线程阻塞时，零进展时段仍计入分母。

测试基于 `80ec8d8433b400fb0dac3d61e695605f4ebd93d7`，Go 1.27.4，s2 为 Linux 6.1、两个逻辑 CPU 的进程亲和性和 Go 并行度 2，RACK 与 UDP GSO 开启。Windows 原生 Python 3.14.7，Linux Python 3.13.5，两台客户端的 Tailscale 均为 1.104.7。两组使用相同的正常超时重传、发送缓存、RACK 和窗口增益 2。正式测试期间临时清空出口的双路径复制选项。程序启动后用直连探测确认 IPv4 端点，以端口关联每条 TCP 流和发送日志。

在单独的检出目录应用同目录的实验补丁，构建命令如下。开关仅用于这个测试版本；正式发布版支持的代理用户名见项目 README。

```sh
git apply /path/to/test-build.patch
go test ./internal/proxy gvisor.dev/gvisor/pkg/tcpip/transport/tcp
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o exitnode ./cmd/exitnode
```

使用同一个测试二进制，用户名 `speed` 开启补偿，`study-fixed` 关闭补偿。关闭时仍然估计确认比例和处理丢失，以目标速率计算 pacing 和拥塞窗口。每个客户端按开、关、关、开的顺序串行下载，用反向顺序的两对结果检查方向是否一致。只有 Windows 两对都支持关闭补偿才提高到 50 Mbps。Linux 对照期间为 s2 的单个 IPv6 UDP 端点临时设置双向过滤，以保持与 Windows 相同的 IPv4 地址族；其他端点不匹配。Linux 保持原接收缓冲自动调优上限 6 MiB。源码实验补丁以 Go overlay 构建，测试二进制 SHA-256 为 `d9c3fbb1d3f0f5c3cada6ebf831562759828079a84a4e78fecdd08694e364ba5`。服务端每秒至多输出一次当前流的速率、确认比例、窗口、SRTT 和恢复计数。以客户源端口校验开关及目标速率，样本中同组始终只有一条流。

```sh
python download.py PROXY_IP:1080 ORIGIN_IPV4 mirror.csclub.uwaterloo.ca \
  /debian-cd/current/amd64/iso-dvd/debian-13.8.0-amd64-DVD-1.iso speed 40
```

更换镜像或版本时，两端应使用同一份足够大的静态文件，下载需持续覆盖测量窗口。累计应用读数和采样时刻保存在结果文件中。出口 CPU 取 systemd 服务的 CPUUsageNSec 增量，客户端分别采集 Tailscale 服务的累计 CPU 时间和 Python 进程 CPU 时间。服务 CPU 的采样包含下载及前后采样开销，100% 代表一个逻辑 CPU。Windows 的 Tailscale 读数合计同名服务进程。后台流量也可能计入这两个服务的 CPU。

## 两端抓包与判据

Windows 用 dumpcap 同时采集 Tailscale 适配器上的代理 TCP 和物理网卡上的下行 WireGuard 报文。s2 用 tcpdump 在出口 IPv4 网卡记录发出的 WireGuard 报文。采用 classic pcap 格式，Windows 截断至 128 字节，s2 截断至 96 字节。原始包可能包含内网地址和握手数据，仓库内保存逐轮数值、采样与分析代码。以下过滤器中的两个 IP 分别取实际代理的 Tailnet 地址和 s2 公网 IPv4。

```sh
dumpcap -F pcap -i TAILSCALE_IF -s 128 -f 'host PROXY_IP and tcp port 1080' -w inner.pcap
dumpcap -F pcap -i CLIENT_NIC -s 128 -f 'src host S2_IPV4 and udp and udp[8:4] = 0x04000000' -w rx.pcap
tcpdump -i SERVER_NIC -s 96 -w tx.pcap 'src host S2_IPV4 and udp and udp[8:4] = 0x04000000'

python capture_stats.py inner inner.pcap CLIENT_SOURCE_PORT
python capture_stats.py outer tx.pcap rx.pcap
```

- **窗口与乱序。** 解析 SYN 中的窗口缩放因子。合并每次 ACK 报告的 SACK 字节区间，累计 ACK 前进时移除已覆盖区间。重建区间数、最右边界距累计 ACK 的跨度都属于线上观测。Windows TCP ESTATS 启用调用返回错误 5，当前进程未获授权，因而无法读取有效的内核 CurReasmQueue。该字段本身的单位也是序列空间跨度的字节数。[Microsoft 接收端统计字段](https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_rec_rod_v0)
- **新增区间。** 只计入此前从未到达、完整落在最近通告窗口内、且与所有已知 SACK 区间均不相邻的载荷。要求其后紧接同一条连接的客户端 ACK，中间没有第二个到达的数据段，累计 ACK 也没有前进。分别统计原有区间少于 48 个及恰有 48 个时，下一个 ACK 任一 SACK 块完整覆盖该载荷的次数。这是反馈行为的直接检验。接收端内部是否分配或丢弃数据仍需内核观测。[RFC 2018 §4](https://www.rfc-editor.org/rfc/rfc2018#section-4)
- **停顿。** 累计 ACK 至少 200 ms 没有前进，期间至少有三个相同 ACK，捕获到了覆盖最早缺口的数据段及随后推进的 ACK。每轮报告这些事件的中位数，包括停顿总时长、补洞数据到达至 ACK 推进的间隔、停顿开始时通告的窗口。重复载荷按观察到的 TCP 序号字节并集去重。
- **外层丢失与批次。** 对总 IPv4 长度 1,100–1,500 字节的 WireGuard 数据报，按接收者索引和计数器逐包匹配。在每个密钥的首尾已收大包之间统计，修剪抓包边界。按服务端网卡时间戳划分固定 1 ms 桶，给出每档发送数和客户端未见数。连续缺失长度按所选大包的序号顺序计算。服务端虚拟网卡时间戳含调度和 offload 影响，不能精确代表物理线路发射间隔。跨端匹配不要求两台机器时钟同步。[QUIC Steps 的 pacing 实测方法](https://arxiv.org/abs/2505.09222)
- **发送日志。** 重传、超时和 DSACK 取本次连接最后一条周期样本的累计值。连接末尾到下一次采样之前可能还有少量事件。pacing 表示内部预算，实际有效吞吐取客户端正文。Hysteria 为其 QUIC Brutal 提供同类补偿开关，本实验直接测量本项目的 TCP 实现。[Hysteria 服务端配置](https://hysteria.network/docs/advanced/Full-Server-Config/)


## 发送批次对照

在同一基线与第一份补丁之上再应用 [pacing.patch](pacing.patch)，两种批次在同一个二进制中对照，SHA-256 为 `42507c33b80d91d9f4f9533a3b6f9a3f06a3598db8f2f414b5610d065b611d93`。两组都关闭速率补偿，目标 40 Mbps、窗口增益 2。默认用户名 `study-fixed` 的批次上限约为 1 ms 的发送量，调度落后时最多追赶 2 ms。用户名 `study-smooth` 将两项分别减到约 0.5 ms 和 1 ms，同时将批次下限由 2 MSS 改为 1 MSS。

Windows 单流按默认、小、小、默认顺序测试。除全程有效吞吐外，还按客户端启动的 UTC 时间对齐 10 秒窗口。外层实际发送速率取对应 WireGuard 密钥下观测到的 IPv4 字节数，包括重传与封装。首尾用匹配到的大包计数器裁切，舍弃启动与不足 10 秒的尾段后，在每对相邻对照内，用 [match_windows.py](match_windows.py) 对实际发送速率相差不超过 1 Mbps 的窗口做一对一匹配。先最大化配对数，再最小化速率差之和；匹配不使用有效吞吐。每个窗口最多用一次。应用采样、服务器网卡和编排脚本使用各自的时钟，窗口边界存在启动与时钟偏差。配置的 40 Mbps 只约束内部发送预算。

## 数据文件

[trials.json](trials.json) 逐轮保留正文累计字节、采样时刻、进程 CPU 秒数、直连探测 RTT、Windows 抓包计数与分析结果。[sender.csv](sender.csv) 保留出口逐流采样。试验名 winI–winL 与 linuxI–linuxL 为补偿对照，winP1–winP4 为 Windows 发送批次对照。每轮用 trials.json 中的 source_port 回放内层 TCP。对于外层批次实验，向分析命令传入 `--start`，取该轮 UTC 启动时刻换算的 Unix 秒，即可复算 10 秒分桶。

本次工作区的 `evidence/tcp-2026-12-03/` 保存仅含包头的 gzip pcap，含本机网络地址。该目录沿用仓库私有证据的忽略规则。内层保留完整 TCP 头与选项，外层保留 WireGuard 类型、接收者索引和计数器。s2 发送文件按客户端已收大包划出的计数器范围裁切。归档保留捕获时间与原始 IP 长度。仓库提供 [包头文件校验值](capture-sha256.txt)，脚本可以直接读取这些压缩文件。

## 预跑与恢复检查

最初暂存目录不允许服务账户进入，从首次 EXEC 失败到代理重新监听经过 77 秒。修复目录权限后，预跑又发现陌生测试用户名会走代理默认 BBR，因而只保留通过服务端诊断校验的 Brutal 数据。原下载循环在长时间无正文时触发 30 秒读取超时；正式序列统一改用固定墙钟截止、独立读取线程和 HTTPResponse.read1。用本地 TLS 源站只发 3 字节后停顿，验证截止时仍能正确计入 3 字节。以上预跑均排除在正式表格之外。

验收结束后，s2 恢复原进程路径，原二进制和配置文件的 SHA-256 均与试验前一致。Windows 重新建立 IPv4 直连，7 秒代理冒烟测试通过 TLS 校验并收到 343,795 字节正文。Linux 临时过滤表与回退定时器均已撤销，接收缓冲上限复核为 6,291,456 字节。两段 s2 tcpdump 均报告内核丢包 0；Windows 八轮内、外层捕获的本地丢包计数也均为 0。
