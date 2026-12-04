# Windows 单连接高丢包时，发送端应怎样使用 ACK

**部署结论：保留 s2 原版。** 真实 Windows 通过同一代理端口下载，两对额外丢包实验中，按确认字节限制新数据的候选平均只有 **4.28 Mbps**，原版 **7.87 Mbps**。去掉前十秒仍为 4.79 对 8.92 Mbps。受控网络上观察到的增益未能复现。另一个提前使用局部 SACK 时间证据的 RACK 候选已在受控高丢包环境退化。

## 网上有哪些可借鉴的方案

| 方案 | 对本项目的意义 |
| --- | --- |
| PRR 和 SafeACK | RFC 9937 §6 按新交付字节给恢复期发包分配额度。累计 ACK 推进且没有新损失时，可以在规定条件下额外放行一个 MSS。纯重复 ACK 没有交付额度，进入恢复时仍可立即首次快重传。Brutal 由目标速率和 RTT 定窗口，不能直接把窗口减半的结果套进来。[RFC 9937](https://www.rfc-editor.org/rfc/rfc9937.html#section-6) · [Google 原始实测论文](https://research.google/pubs/proportional-rate-reduction-for-tcp/) |
| RACK、TLP 和 DSACK | RACK 根据发送时间和后来发出的数据已经到达的证据判丢，也能识别重传再次丢失。DSACK 能揭示重复交付，帮助容忍乱序。TLP 针对尾部缺反馈，标准有明确的启动条件和 RTO 兜底。当前 gVisor 分支已有这些机制。进一步可以验证一个发送批次中只有部分字节被 SACK 时，其时间证据是否足够可靠。[RFC 8985](https://www.rfc-editor.org/rfc/rfc8985.html) · [Linux RACK 源码](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/tcp_recovery.c) |
| 按序号选择待重传段 | RFC 6675 的 NextSeg 首先选择满足判丢条件的最小未确认序号。若考虑根据 Windows 的反馈去优先桥接两段已知区间，可在多个已判丢、已经允许发送的候选之间试排顺序。Windows 接收侧曾观察到扩展既有区间与创建全新区间的确认率有很大差异。吞吐收益仍需单独检验。[RFC 6675 §4](https://www.rfc-editor.org/rfc/rfc6675.html#section-4) · [本项目的相邻区间观测](../2026-12-04-windows/README.md) |
| 固定速率下的 pacing 和突发大小 | FreeBSD RACK 可以为恢复期单设速率和每批报文数。实现者提醒，静态 pacing 叠加 PRR 可能压低实际发送速率，缩小 TSO 批次也会增加 CPU 开销。此前本项目把全程批次减半后，两对整轮吞吐都下降。进一步实验应限定在恢复期，并同时计入重传的外层开销。[此前的固定速率对照](../2026-12-03-tcp/README.md#把发送批次减半之后)[FreeBSD 实现者说明](https://freebsdfoundation.org/our-work/journal/browser-based-edition/networking-3/adventures-in-tcp-ip-static-pacing/) |
| 识别丢弃式限速 | R-TCP 在 Linux 发送端识别受限速的连接，论文报告冗余重传最多减少 88%，应用吞吐大致持平。论文研究的运营商限速与本链路晚间现象是否相同，仍须测量。可用相近时段的多个发送速率，比较发送速率跨过某个值时丢包是否明显增加。[NSDI 2026 原论文](https://www.usenix.org/conference/nsdi26/presentation/zhu) · [SIGCOMM 2016 公网测量](https://research.google/pubs/an-internet-wide-analysis-of-traffic-policing/) |

微软 TCP 团队解释过，接收重组队列的区间数用尽后，接收端可能持续发回相同的 SACK，直到已存在的缺口被填上。微软还注明，其 A/B 测试未能单独量出 PRR 的增益。窗口自动调优管理字节容量。抓包里重建的 48 个区间是这台 Windows 在这些流上的观测值。单个 ACK 的 TCP 选项空间最多容纳四个 SACK 块，需要跨多次 ACK 合并才能获得上述区间数。[微软重组队列说明](https://techcommunity.microsoft.com/blog/networkingblog/algorithmic-improvements-boost-tcp-performance-on-the-internet/2347061) · [微软窗口文档](https://learn.microsoft.com/en-us/windows-server/networking/technologies/network-subsystem/net-sub-performance-tuning-nics) · [RFC 2018 §3](https://www.rfc-editor.org/rfc/rfc2018.html#section-3)

## 从已有两端记录中能判断什么

前一晚四条 Windows 流中，筛出累计 ACK 停住至少 200 ms、至少收到三个未推进的 ACK、并观察到缺口填充的 749 个完整停顿。其中 294,534 个未推进的 ACK 重复旧信息，210,085 个报告了新收到的字节。334 个停顿里重复信息占多数，每个停顿也都曾有过新 SACK。早上两次生产验收分别有 0 和 1,728 个重复信息 ACK，合计仍有 473,561 个提供新信息的 ACK。按收到的 ACK 个数放行会高估交付，等到累计 ACK 前进才允许发任何新数据又可能长时间闲置。[逐流计数](ack-progress.csv)

再用服务器同一台机器的时钟对齐最早缺口送修、后发数据第一次得到 SACK 的证据，以及最早缺口被再次判丢的时间。压力组 179 次队首修复中，22 次在相同缺口上观察到再次判丢。其中 4 次满足严格的样本匹配，证据出现到再次判丢的中位数为 36.374 ms。自然流的 36 次修复没有观察到这样的再次判丢。未匹配的样本无法用这个方法估算。这四次不足以支持全局提前启动重传。[同钟记录](sender-evidence.csv)

## 两个发送端候选的差异

- **budget** 只在 Brutal 快速恢复期间为未发送的新数据计额度。新增交付量取累计 ACK 的前进字节数加 SACK 记分板已确认总字节的净变化，避免累计 ACK 再次为 SACK 过的字节计数。新数据和修复包都消耗额度，修复包在额度为零时仍按原机制发送。累计 ACK 推进且当前 RACK 扫描没有标出新丢失时额外给一个 MSS。这只借用了 SafeACK 的思路，未实现 RFC 的全部窗口比例控制。
- **rack** 用首次发送的 GSO 聚合段中首次得到 SACK 的右边界推进 RACK 的时间参照。其余字节仍待确认。计数器记录这种局部证据实际被采用的次数。基线、两种候选均保留标准超时重传和相同的 Brutal 目标。

## 测试方法

所有对照均为单 TCP 正文下载。Linux 环境使用仓库原版 Tailscale 基准和先前的 48 区间接收器模型，包含模拟拒收时仍发送 ACK 的情况。表中原样保留无正文窗口与基准失败退出码。[Linux 全部短测](linux-trials.csv)

原生 Windows 通过直连 Tailnet 访问 rc-homeserver 内隔离的 gVisor HTTP 正文源。gVisor 发送的数据经 TUN、Linux 路由和 Tailscale 到达 Windows，Python 直接连指定地址。预热 8 秒后测 40 秒，每 5 秒统计一次实际收到的正文。Brutal 目标 40 Mbps，窗口增益 2，两方向 netem 各限制 70 Mbps，各加 86 ms 延迟，上行独立丢包 1%。下行在配对内用同一随机种子与丢包率；不同算法发出的数据包不同，同一种子也不能保证同一 TCP 序号丢失。软件 GSO 组在 netem 前拆成可以独立丢弃的报文。该组逐轮重建 qdisc、抓取真正的 Windows ACK，并用 Windows 自己记录的测量起止时间筛选。非 GSO 的首批实验未逐轮抓包。

[Windows 逐轮结果](windows-trials.csv) 中，budget_waits 和 partial_samples 是整个流最后一次采样的累计计数。zero_5s 为测量窗口内正文完全不前进的 5 秒桶数。stalls_200ms 为两个累计 ACK 前进事件间至少 200 ms、且期间至少有三次重复累计 ACK 的完整间隔，两端点均须落在测量期。这里的单向抓包只证明接收端确认停顿，不用于反推缺口到达时间。

[实验补丁](study.patch) 适用于 a74b7f4。应用到独立检出，W2_LAB_RECOVERY 设为 base、budget 或 rack 选择模式。可用 [ACK 分析](ack_progress.py)、[发送端事件分析](sender_evidence.py) 和 [Windows 轮次分析](windows_trials.py) 重算摘要。原始报文不入库。

## 原生 Windows 在受控丢包下的结果

| 发送分段 | 下行丢包 | 种子数 | 基线平均 Mbps | budget 平均 Mbps | budget 较快的对数 | rack 平均 Mbps |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 无 GSO | 15% | 4 | 7.14 | 10.63 | 4/4 | — |
| 软件 GSO | 15% | 2 | 9.03 | 10.40 | 2/2 | 2.70 |
| 无 GSO | 1% | 2 | 24.31 | 25.10 | 2/2 | — |
| 软件 GSO | 1% | 1 | 25.94 | 24.46 | 0/1 | 26.94 |

在两个 15% 丢包的软件 GSO 配对中，三个模式都曾重建出 48 个 SACK 区间。rack 每轮实际采用局部时间证据超过 6,000 次，吞吐均低于基线，完整 ACK 停顿的 P90 均超过 1.5 秒。budget 在同组两轮均有收益，1% 丢包的软件 GSO 单对则较慢。合并高丢包与低丢包结果会掩盖这个差异。

## s2 真实代理的交叉复验

仅在指定 Windows 设备的实验连接上选择策略。使用 Windows 自带 OpenSSH 管理 s2，下载使用原生 Python，显式连接同一个 Tailnet HTTP CONNECT 代理，验证远端镜像的 TLS 证书及 HTTP 200，按正文计数。每轮固定同一个出口 IPv4 和 UDP 1723，Brutal 目标 40 Mbps、窗口增益 2。自然流包含路径自身丢包。压力流另在 s2 加密前对该实验连接的大 TCP 报文按固定伪随机序列丢约 13%，重传也独立参与。人工丢弃没有进入服务器的外层抓包，表中外层大包未见率只计服务器确实发出、在 Windows 物理网卡未匹配的 WireGuard 大包。长时间转发使用同一份服务配置。

[现场逐轮表](field-trials.csv) 的 Mbps 包含建连和首字节等待，after_first_10s_mbps 用同一连接最后约 50 秒的净正文计算。每个策略都在同一场景做正序和反序对照。不能让真实公网在相邻两轮重放相同的队列和丢包。峰值取对齐下载起点的 10 秒桶，服务 CPU 和 Windows Tailscale CPU 以单核满载为 100%。实验结束时关闭注入。较高的正文/外层字节比说明这轮发送的字节利用率较高，同时要看每秒实际交付的正文。

两对压力测试都出现了与受控环境相反的结果。基线和 budget 的整轮正文分别为 7.95 对 3.99 Mbps、7.79 对 4.58 Mbps。反序那对的自然外层大包未见率非常接近（基线 1.54%，budget 1.57%）。忽略前十秒，基线仍为 9.10 Mbps，budget 为 5.06 Mbps。该对的完整队首停顿中位数分别为 257 和 511 ms，两轮均无零窗口 ACK。第一对的 budget 节省了大量发送字节，第二对中每外层字节的正文交付反而也变少。由此不能把真实链路退化归因于统一的节流机制，已足以否决按当前方案上线。

自然链路两轮平均为基线 38.28 Mbps、budget 38.59 Mbps，最后约 50 秒分别为 40.44、40.28 Mbps。整轮四次的外层大包未见率在 1.23%–2.75%。全部八轮的外层对齐 10 秒桶最高为 49.67 Mbps。目标固定 40 Mbps，这些读数不能估计本机 70 Mbps 上限。原服务与配置均已恢复并校验。

下一轮优先验证**该把哪一段已判丢数据先补回去**。先从发送队列记录每次允许重传时有哪些缺口，再对齐 Windows 的 ACK，区分能立即推进累计 ACK、能合并两个已知区间和只会扩展区间的修复。在相同速率、相同重传机会下比较调度顺序。足够多的发送决策确实存在多段可选，才有改动调度的收益空间。
