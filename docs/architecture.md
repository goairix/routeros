# Rust 企业路由系统的整体代码架构

**评审建议**　保留一个 Rust Cargo 包和一个 `routeros` 二进制。每台路由器运行一个负责配置的管理进程，Linux 内核转发数据包。新增业务按职责分模块。双机模式增加对端管理进程和独立仲裁器。这个边界沿用已实现的单机事务，也允许更换动态协议引擎。

代码现状包含双机配置复制实施计划的七项交付。Rust 已实现单机配置、VyOS 风格的双栈静态路由与接口地址交互终端，以及双机配置复制的仲裁、暂存、传输和引导。Linux 三进程实验通过真实 CLI、双栈探针和内核路由事件验证提交、回滚与显式换任。Rust 已在隔离 Linux 环境接入 FRR 8.4.4，验证了单机与双机的双栈 OSPF、业务转发和超时回滚。网关组件另有 PVE 实验记录。[交互 CLI 风格评估](cli-style-evaluation.md) · [HA 实施计划](superpowers/plans/2026-12-01-ha-config-replication-implementation.md) · [PVE 实测](validation/2026-12-01-pve-ha.md)

## 代码目录树

未标注状态的路径已在仓库中。`[建议]` 表示建议的模块位置。目录上的标记适用于其子项。

```text
routeros/
├── Cargo.toml                       # Rust 包、工具链要求和依赖
├── Cargo.lock                       # 构建使用的依赖版本
├── src/
│   ├── lib.rs                       # 配置、路由与 HA 模块的公共入口
│   ├── main.rs                      # 命令行入口，分派客户端命令和 serve
│   ├── service.rs                   # Unix socket 服务、请求处理和配置写入调度
│   ├── service/edit.rs              # 草稿基线校验与配置合并
│   ├── service/protocols.rs         # 单机协议预检、提交、恢复与状态查询
│   ├── service/wan.rs               # 单机线路预检与同版本的写入、回滚
│   ├── transaction.rs               # 配置版本、限时确认和超时回滚
│   ├── store.rs                     # 状态目录锁、快照读写和原子替换
│   ├── iproute2.rs                  # 在节点网络命名空间执行有时限的 ip 命令
│   ├── routes/
│   │   ├── mod.rs                   # 静态路由模型、输入校验和后端接口
│   │   ├── linux.rs                 # Linux 路由表查询、写入和回读
│   │   └── recovery.rs              # 操作日志、冲突检测和逐项恢复
│   ├── ha/                          # 双机配置复制与接管
│   │   ├── mod.rs                   # 可复制的配置正文与摘要
│   │   ├── authority.rs             # 主机任期、版本分配和仲裁决定
│   │   ├── authority/               # 开机计时、截止时间与仲裁测试
│   │   ├── bootstrap.rs             # 原状态备份、节点绑定与无主引导
│   │   ├── bootstrap/control.rs     # 隔离后换任、持久角色证据与重启核对
│   │   ├── replica.rs               # 节点暂存与持久化回执
│   │   ├── wire.rs                  # 节点间消息与配置传输
│   │   ├── gate.rs                  # Linux 双栈转发门禁与候选许可到期
│   │   ├── gate/bgp.rs              # 受管 TCP/179 双向隔离与限时许可回读
│   │   ├── gate/wan.rs              # HA 门禁核对受管分类器的 hook、动作与标记位
│   │   ├── gate/fence.rs            # 仲裁侧业务端口隔离、身份核对与重接
│   │   ├── node.rs                  # 提交、确认、超时回滚与请求状态查询
│   │   └── node/
│   │       ├── runtime.rs           # 绑定节点命名空间、门禁和复制通道
│   │       ├── routes.rs            # 双端预检、本机逐键应用、回读与恢复
│   │       ├── bgp.rs               # 主备发布顺序、连接复位与任期核验
│   │       ├── wan.rs               # 双端预检、节点本地选路及探测
│   │       ├── protocols.rs         # 按本机任期推进 FRR 写入、回读与回滚
│   │       └── tests.rs             # 协调器故障与重试测试
│   ├── cli/
│   │   ├── mod.rs                   # VyOS 风格交互、会话私有草稿与差异展示
│   │   ├── bgp.rs                   # 邻居、收发清单的配置树与差异
│   │   ├── wan.rs                   # 线路子树的编辑、比较及 JSON 转换
│   │   ├── ospf.rs                  # 按节点编辑协议实例并生成草稿差异
│   │   └── completion.rs            # 当前模式的命令语法、Tab 候选与上下文帮助
│   ├── interfaces/
│   │   ├── mod.rs                   # 按节点查询 Linux 接口和地址实况
│   │   ├── address.rs               # 主机 CIDR、节点与 VIP 归属、候选预检
│   │   └── recovery.rs              # 本机地址回执、DAD、依赖检查与逐项补偿
│   ├── protocols/
│   │   ├── mod.rs                   # 动态协议入口
│   │   ├── frr.rs                   # 绑定节点和网络命名空间的有界 VTY 会话
│   │   ├── bgp/
│   │   │   ├── mod.rs               # 本地 AS、邻居和精确前缀清单
│   │   │   ├── frr.rs               # FRR 策略编译、现场投影和邻居查询
│   │   │   └── recovery.rs          # 逐项写入意图、回读和幂等恢复
│   │   └── ospf/
│   │       ├── mod.rs               # 按节点及地址族校验、合并协议配置
│   │       ├── frr.rs               # 绑定本机 FRR、读回运行配置、逐项写入
│   │       └── recovery.rs          # 持久游标、失败补偿、守护进程重启恢复
│   ├── wan/
│   │   ├── mod.rs                   # 节点与线路意图、输入兼容和本机绑定预检
│   │   ├── health.rs                # 各族各出口独立的连续轮次判定
│   │   ├── probe.rs                 # 绑定出口、线路标记和源地址的 ICMP 探测
│   │   ├── runtime.rs               # 调度探测、选择新流出口并发布观测结果
│   │   ├── linux.rs                 # nftables、连接标记、策略表和回读
│   │   └── recovery.rs              # 内核写入回执、状态重放与已占用标记保护
│   ├── firewall/                    # [建议] IPv4、IPv6 访问控制
│   └── nat/                         # [建议] IPv4 地址转换
├── tests/
│   ├── linux_wan.rs                 # 运营商、动态协议、配置恢复与 SNAT 原流实验入口
│   ├── wan/                         # 客户端、双运营商、事务与 conntrackd 实验
│   ├── ha/wan_lab.py                # 仲裁和两节点实际转发门禁
│   ├── bgp/wan_routes.py            # 更具体路由与运营商侧发布观测
│   ├── config_cli.rs                # 单机 CLI 与配置事务集成测试
│   ├── linux_ebgp.rs                # 双栈来源、事务与真实业务验收入口
│   ├── bgp/{lab,updates}.py         # 两家运营商、业务主机和 MRT 更新记录
│   ├── ha/ebgp_lab.py               # 主备发布权、暂停跨期限与重新接线
│   ├── linux_ospf.rs                # 真实 FRR 单机事务、协议故障与双向双栈转发
│   ├── ospf/lab.py                  # 独立实例、业务端和故障注入
│   ├── ha/ospf_lab.py               # 备机学习、独立转发门禁和换任后协议回滚
│   ├── linux_static_routes.rs       # Linux 命名空间内的双栈地址及路由事务测试
│   ├── pve/ha/                      # 已有 PVE 实验脚本与转发控制回归
│   ├── ha_bootstrap.rs              # 集群引导与中断恢复
│   ├── ha_cluster.rs                # 三进程验收用例入口
│   ├── ha/support.rs                # 在独立网络命名空间启动测试
│   ├── ha/cluster_lab.py            # 三进程故障顺序与业务端断言
│   ├── ha/messages.py               # 定点延迟或丢弃实验套接字上的消息
│   ├── ha/arbiter_fault.c           # 实验仲裁进程的墙钟和目录同步故障
│   ├── ha/gate_lab.py               # 隔离网络、进程故障注入与双栈探针
│   ├── ha/route_lab.py              # 双机路由选路、冲突与确认回执故障实验
│   ├── linux_ha_gate.rs             # 暂停管理进程及换任后的实际转发
│   └── linux_ha_routes.rs           # Linux 双机静态路由归属与恢复验收
└── docs/
    ├── architecture.md              # 项目整体架构
    ├── cli-style-evaluation.md      # CLI 选型与操作示例
    ├── superpowers/specs/           # 功能规格
    ├── superpowers/plans/           # 实施与验收计划
    └── validation/                  # 实验环境与实测结果
```

## 进程与数据流

```mermaid
flowchart TB
    cli["运维交互 CLI 或批处理 CLI"]
    node["节点 A · routeros serve"]
    disk["A 的快照、配置版本、内核操作日志"]
    peer["节点 B · routeros serve 和 B 的本机日志"]
    auth["独立仲裁器 · 任期、版本决定、原截止时间"]
    proto["FRRouting · ospfd、ospf6d、bgpd、zebra"]
    kernel["Linux · 路由表、策略规则、Netfilter、conntrack"]
    lan["LAN 业务包"]
    wan["WAN 业务包"]
    cli -->|"本机 Unix socket"| node
    node --> disk
    node <-->|"暂存版本和持久回执"| peer
    node <-->|"配置和角色决定"| auth
    peer <--> auth
    node -->|"协议配置与查询"| proto
    proto -->|"选定的动态路由"| kernel
    node -->|"受管静态路由、出口策略、NAT 和访问控制"| kernel
    lan <--> kernel
    kernel <--> wan
```

图中画出 A 的数据面，B 使用相同部署。两端的 conntrack 状态复制传输 TCP/UDP 会话和 NAT 映射。配置复制传输配置版本、基线及确认期限，两者分别报告同步健康。实体机与虚拟机共用 Linux 软件栈，网卡身份、驱动性能和旧主隔离能力按部署环境验证。[双机接管设计](superpowers/specs/2026-12-01-stateful-ha-pve-design.md)

## 代码地图

| 边界和建议位置 | 职责、调用方向和实现状态 |
| --- | --- |
| 入口 `src/main.rs` 与 `src/cli/mod.rs` | `shell` 管理会话私有草稿，用 `set/delete` 编辑、`compare` 审阅，用 Tab 补全命令路径、`?` 查看参数语法。两种入口共用服务命令，系统写权限属于服务。[CLI 入口](../src/main.rs) |
| 服务与配置事务 `src/service.rs`、`src/transaction.rs` | 现有 `Manager` 串行处理配置请求。事务维护已确认版本、待确认版本和截止时间。新增读取编辑基线和有条件提交的服务请求。角色判断、冲突判定与超时回滚均由服务执行，CLI 退出后计时继续。[服务](../src/service.rs) · [版本状态](../src/transaction.rs) |
| 存储 `src/store.rs` | 已实现目录锁、原子替换及目录同步。集群配置保存可移植的意图。ifindex、MAC、命名空间、安装结果和恢复日志由各节点保存。[本机存储](../src/store.rs) |
| 静态路由 `src/routes/{mod,linux,recovery}.rs` | 已实现双栈单下一跳静态路由。模型按目的前缀和 metric 等字段校验，Linux 适配器读取各表、写入主表，恢复模块逐项核对和回滚。人工、内核、DHCP、RA 和动态协议安装的路由保留原管理权。[模型](../src/routes/mod.rs) · [Linux 适配](../src/routes/linux.rs) · [恢复](../src/routes/recovery.rs) |
| 双机 `src/ha/` | **部分实现**。仲裁器串行记录任期与配置决定，节点持久暂存并通过本机 Unix socket 复制正文。CLI 支持无主引导和仲裁状态查询。在专属 Linux 命名空间可显式换任和重接备机，旧主由外侧端口隔离。内核负责执行候选许可的到期时间。节点协调器接入双栈静态路由提交、确认和回滚。主备分别预检同名出口，在各自的内核中建立和回读受管条目。换任沿用原确认期限，冲突时保留外部条目并逐键报告。接口和故障时序见[配置复制规格](superpowers/specs/2026-12-01-ha-config-replication-design.md)。 |
| 接口 `src/interfaces/` | 已实现节点静态地址与共享 VIP。提交、版本确认和超时回滚与路由共用一次事务。节点回执记录本机接口身份，复制正文仅携带地址意图。重接前，仲裁器核对备机实况及其恢复日志。逻辑出口管理留待后续。[地址规格](superpowers/specs/2026-12-02-interface-addresses-design.md) · [地址恢复实现](../src/interfaces/recovery.rs) |
| 动态路由 `src/protocols/` | 已实现默认表、骨干区域的 OSPFv2 和 OSPFv3。Rust 保存配置版本和本机写入回执，FRR 建立邻接并由 zebra 安装动态路由。两端可独立学习路由，节点协调器控制业务转发。双栈 eBGP 按邻居限制收发，主机的发布许可与转发门禁共用内核期限。[协议设计](superpowers/specs/2026-12-02-dual-stack-ospf-design.md) |
| 多线路 `src/wan/` | **已实现，隔离 Linux 验证**。每条线路独立探测 IPv4、IPv6。主备或等权分担仅改变普通新 TCP、UDP 连接的出口。原连接继续查原线路的专属表，线路物理中断时其业务可能中断。HA 复制配置，两端各自探测，业务放行沿用节点门禁。[验收记录](superpowers/plans/2026-12-02-dual-stack-multi-wan-implementation.md#实施与验收记录) |
| 网关策略 `src/firewall/`、`src/nat/` | **建议**。分别编译双栈访问控制和 IPv4 NAT，在 Linux 的受管规则对象上执行并回读。与多 WAN 约定连接标记与出口归属。VIP 接管和会话同步可复用实验中的 Keepalived、conntrackd，产品级授权、同步降级告警和回切由 HA 管理。 |

首版只为开始交付的模块创建目录。若后续某个模块需要独立的升级周期或权限隔离，再拆成 crate 或独立服务。私有 socket 和状态目录沿用本机用户权限边界。建议运维查询统一携带节点、角色、配置版本，并分别显示期望配置与实际应用结果，方便把路由冲突定位到具体节点。

Rust 管理进程承接配置与状态事件，数据包走内核。万兆指标需在参考硬件上开启 IPv4 NAT、双栈访问控制及状态同步，分别测试双向合计 10 Gbit/s 和上下行同时各 10 Gbit/s。

## 动态路由引擎选型建议

首批已接入 FRRouting（FRR），用 OSPFv2 学习 IPv4 网段、OSPFv3 学习 IPv6 网段。项目已有 FRR 8.4.4 的 PVE 对照记录，两台实验路由器分别建立了两种 OSPF 邻接和双栈 eBGP 会话。本地 Linux 实验进一步通过 Rust CLI 验证了 OSPF 配置提交、失败恢复、状态回读和实际业务转发。[PVE 邻居与转发表实测](superpowers/plans/2026-12-01-stateful-ha-pve-validation.md)

| 路线 | 首批开发工作与选择依据 |
| --- | --- |
| Rust 管理 FRR | 复用已验证的协议进程。Rust 管理配置版本、确认期限和回滚，FRR 维护邻居、计算动态路由，由 zebra 写入内核。首个接入风险是部分协议配置已生效时如何恢复，以及不同打包版本提供哪些配置和查询接口。验证应固定 FRR 版本。[OSPFv2](https://docs.frrouting.org/en/stable-10.4/ospfd.html) · [OSPFv3](https://docs.frrouting.org/en/stable-10.4/ospf6d.html) |
| 接入现有 Rust 协议栈 Holo | Holo 提供 OSPF 实现、YANG 模型及 gRPC、gNMI 管理接口。采用它需要对接两边的配置事务，并重新验证协议互通、路由撤回和进程恢复。当前项目缺少相同拓扑下的 Holo 实测。[Holo 项目说明](https://github.com/holo-routing/holo) |
| 从零实现协议 | 团队同时承担邻居状态机、链路状态数据库、最短路径计算，以及与其他厂商设备互通的长期维护。首批工作将从配置接入扩展到协议实现，商用验收范围最大。 |

首个本地验收使用两台逻辑路由器、一个骨干区域（area 0）和一对双栈邻居。管理员通过现有 CLI 限时提交，须能查到两种邻接均为 Full、Linux 已安装对端通告的两个业务前缀，并从业务端实际转发。超时回滚后须恢复上一个协议配置，核对本次引入的动态路由已撤回，原有静态路由仍可用。双栈 eBGP 在相同 FRR 版本下增加了两个独立运营商，验证默认路由与指定前缀、旧路径撤回和跨任期回滚。功能验收分别记录本机隔离、运营商撤路和业务恢复。1 秒接管留待专项验证。[eBGP 验收记录](superpowers/plans/2026-12-02-dual-stack-ebgp-implementation.md#实施与验收记录)

## 同一次静态路由变更怎么走

1. **编辑。** 现有脚本仍可传入配置文件。交互 CLI 读取已确认版本和受管路由集合建立草稿。HA 草稿同时记录集群、主机与任期。服务在提交时将路由合并到该基线的原始配置上，保留其他 JSON 字段及数值精度。草稿只属于编辑会话，提交获准后才进入有期限的待确认状态。编辑一条路由时保留同前缀其他 metric 的条目、无关配置和未知字段。
2. **提交。** 服务在同一写入顺序中检查草稿基线、当前角色、在途事务和现场冲突。另一位管理员已确认新版本时拒绝旧草稿，允许管理员查看差异并重新编辑。路由预检包含目标出口与外部同键条目。双机模式还须先取得备机持久回执，再由仲裁器准许生效。
3. **执行。** 先保存本机意图，再写内核并回读。成功响应带待确认版本和原截止时间。若某条路由被外部接管，保留外部修改，继续恢复其他安全条目，在状态查询里指出未恢复的具体路由。
4. **确认或恢复。** 运维在原期限内按版本确认。无人确认时按原期限在线回滚。HA 接管延续该期限。若确认已发出、结果未知且到期仍无法核实，关闭受影响的转发，保留独立管理路径。查询分别显示仲裁决定、本机已应用版本和内核实况。[静态路由约束](superpowers/specs/2026-12-01-dual-stack-static-routes-design.md) · [HA 决定与恢复](superpowers/specs/2026-12-01-ha-config-replication-design.md)

## 地址与路由共用一个版本

一次提交可以同时为接口增加带前缀的地址，并通过该子网安装静态路由。协调器先持久化变更意图，增加地址并回读，再处理路由，最后撤下旧地址。IPv6 须完成重复地址检测。外部从地址或路由会被连带删除时，协调器保留现场。回滚按相反的依赖顺序处理，单项冲突会保留到运维核对后再次执行 `route reconcile`。[单机协调器](../src/service.rs) · [地址回执与恢复](../src/interfaces/recovery.rs)

双机分别保存本机的接口标识、地址回执和操作进度。主机在取得备机对候选正文的持久回执后应用候选。备机在确认后应用自己的普通地址，接管待确认版本时沿用原期限。VIP 由当前主机启用。仲裁器在外侧隔离旧主后换任，重接旧主前检查其内核地址和仍可能恢复 VIP 的持久日志。[节点协调器](../src/ha/node.rs) · [端口隔离与重接](../src/ha/bootstrap/control.rs)

## 交付顺序与验收

| 阶段 | 可观察的交付结果 |
| --- | --- |
| 单机双栈静态路由，已有 | 真实 CLI 通过私有 socket 提交，在 Linux 命名空间按目的地址查选路。超时后撤回受管变更，外部条目保留。[已有 Linux 集成测试](../tests/linux_static_routes.rs) |
| 双机事务与交互入口 | 本机三进程故障验收已完成。跨机认证、持久仲裁与实际隔离路径由 PVE 集成验证。Linux 隔离测试覆盖两个会话并发编辑、拒绝旧草稿和超时恢复。双机用例从 A 提交双栈路由，在 B 继承原截止时间后用新会话确认，并从业务端探测两个目标网段。批处理 JSON 输出和退出码列入回归。 |
| 动态协议与多 WAN | 企业内部对端建立 IPv4、IPv6 的 OSPF 邻接，eBGP 只接受默认路由和允许的前缀。单独切断线路 A 的 IPv4 上游，新 IPv4 连接转到 B，IPv6 继续按原策略选路。 |
| 网关与商用验证 | 双栈 ACL、IPv4 NAT 和会话同步同时开启。整机故障后从业务端核对已同步 TCP/UDP 双向恢复、原映射和 1 秒目标。PVE 上的组件实验提供对照，量产承诺另需参考硬件、负载和轮数。[实验条件与实测边界](validation/2026-12-01-pve-ha.md) |

接口地址实验涵盖两种业务端状态。清除邻居缓存后，验证客户端能重新解析到新主的 MAC。保留 LAN 和 WAN 两侧已有的 ARP 与 IPv6 邻居缓存时，本地六轮显式换任中，四个方向全部恢复用时 40.7–50.7 秒。整机故障下的 1 秒目标仍待 Rust 实现在 PVE 上验收。[双机业务端用例](../tests/ha/cluster_lab.py) · [保留邻居缓存的测量记录](validation/2026-12-02-warm-neighbor-failover.md)

当前实现按命名空间、接口身份、地址属性和持久写入回执核对地址所有权。外部程序在两次核对之间删除并原样重建同一地址时，iproute2 快照无法区分这两次安装。
