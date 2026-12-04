# 复测方法与口径

## 实际代理与路径

发送端代码基准为提交 `8bbaf5c`。现场使用原版 Windows Tailscale、Windows OpenSSH、原生 Python 和一条 HTTP CONNECT 隧道，随后执行带证书校验的 HTTPS 下载。正文吞吐包含建连、首字节和停顿。每 10 秒及结束时取累计正文。固定 Brutal 目标 40 Mbps，窗口增益 2。独立下载串行执行。服务端和 Windows 分别采集外层 WireGuard 大包，按接收者索引和计数器比对。Windows 虚拟网卡同时采集 TCP 头部。原始包头保存在私有归档。UTC 时间、直连端口、客户端的直连探测 RTT 和每轮速度随 CSV 提供。[Python 下载器](../2026-12-03-tcp/download.py) · [外层计数器算法](../2026-12-03-tcp/capture_stats.py)

压力组只在指定客户端、指定下载流上，对分段后、加密前且长度至少 1,100 字节的数据报逐次伪随机丢弃 13%。每次发送和副本分别参与抽样。外层未见率的分母只包括通过注入器后真正发送、且处于双端可比计数器区间的大包。自然组完全不注入。普通对照和候选共用路由、代理、镜像和目标速率。[各策略的实验补丁](study.patch)

早期轮次只在开测前检查直连，同时独立核对外层数据。当端口 1723 在开测后转入中继时，增加每三秒的 Windows Tailscale 状态采样。后续直连组要求每个样本的当前地址均为本轮真实公网端口，还检查样本数量和时间跨度。端点中途切换、无法建立直连的尝试单列，不纳入直连吞吐对照。

在相同基准的独立工作树执行 `git apply /绝对路径/study.patch`，然后运行 `go test ./... gvisor.dev/gvisor/pkg/tcpip/transport/tcp` 与 `CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' ./cmd/exitnode`。实验进程须将 `W2_STUDY_CLIENT_IP` 设为测试机 Tailnet IPv4。代理用户名形如 `stress-longpair` 或 `lab-base`，密码为 `40@2`。前缀决定是否注入，后缀选择策略。生产功能和实验配置分别构建。实验开关只用于独立复测。

## 接收端对照

本地网络命名空间使用原版 Linux Tailscale，双向各增加 91 ms 延迟、分别限速 70 Mbps，上行丢包 1%。除 Linux 原生对照外，在接收端模拟最多保留 48 个不连续区间，满时拒收不能连接到既有区间的数据，并回送当前 ACK。成对使用同一 netem 种子，原发、重传和额外副本的发送次序不同，因此同一种子不会丢掉完全相同的 TCP 字节。正文在预热后按 10 秒计。表中保留连接失败、零进度以及吞吐过低的测量。该组采用 256 KiB 的副本历史。[40 秒全部配对](local-short.csv) · [120 秒独立复测](local-long.csv)

另一条受控线路使用真实 Windows 接收端，经已验证直连的 rc-homeserver 访问隔离的 gVisor TCP 正文源。Linux 网络命名空间只对测试客户端与测试端口转发。双向各增加 86 ms 延迟，各限速 70 Mbps，上行丢包 1%，每对重新创建下载方向的 qdisc 并指定同一个种子。Windows Python 发出单个 HTTP GET，检查状态、长度和首块正文，预热 8 秒，随后每 5 秒记录实际读取量。服务器设置 40 Mbps、增益 2，RACK 开启，分段后的包进入 netem。普通与双发使用同一个进程，双发使用较长的副本记录。服务器 CPU 用该进程的用户与内核 CPU 时间差计算，100% 为一个逻辑 CPU，采样包含本轮预热。[隔离源站](native_windows_origin.go) · [Windows 单连接读数](native_windows_receiver.py)

从项目根目录执行 `go build -o /tmp/validation-origin ./docs/research/2026-12-04-loss-recovery/native_windows_origin.go` 可构建隔离源站。源站使用测试命名空间内的 `simtun`、MTU 1280、地址 `198.18.247.5`，监听端口由命令行指定。Windows 客户端参数依次为测试地址、测量秒数、预热秒数和 `base` 或 `pair`。本次实验只向测试机转发 44872/TCP。

受控组每轮分别在两条隔离 veth 的出口建立 `netem delay 86ms loss random <百分比>% rate 70mbit limit 12000 seed <种子>`。下行使用表中种子，上行使用该值加一。K1、K2 只有开测前的直连探测，其余各轮还记录传输中的路径。每轮报告的最快或最慢五秒基于等长读取窗口，正文均速直接使用完整测量时间。接收端与应用无需管理员权限。

## 带宽与 CPU 的分母

公网主表的 `body_mbps` 是 HTTPS 正文字节除以从连接准备到最后一次采样的墙钟时间。`outer_large_unseen_pct` 是服务器抓到而 Windows 外网口未见的外层 IPv4 大包比例，只在两端可比的 WireGuard 密钥索引与计数器范围内计算。两端抓包出现内核或接口丢弃时，该比例可能包含采集损失。`peak_10s_outer_mbps` 按对齐开测时间的十秒桶计，`rolling_peak_outer_mbps` 取任意连续十秒的最高外层 IPv4 字节速率，均包含副本、重传及封装。该下行测量不包含以太网开销、上行 ACK 或其他密钥索引的流量。

公网服务 CPU 按 systemd 单元 CPU 时间差计算；Windows 的 Tailscale 后台进程和 Python 下载器分别计时，均以一个逻辑核满载为 100%。Windows 后台进程采样区间略长于正文读取时间。路径每三秒抽样，端口探测 RTT 为开测前的单次 Tailscale ping。各项数字只解释实际采样的连接。
