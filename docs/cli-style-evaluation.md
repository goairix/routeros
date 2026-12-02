# 企业路由 CLI 风格选型

**已确定首版交互 CLI 采用 VyOS 风格的配置树**。2026-12-02 经 HITL 选定 `set`、`delete`、`compare` 为编辑与审阅的主要操作。运维人员可用 `show` 看实况，进入 `configure` 后编辑私有草稿。配置提交、按版本确认、超时在线回滚和双机接管遵循 RouterOS 的事务规则。已有 JSON 文件命令仍是脚本入口。静态路由与接口地址的交互入口为 `routeros --state-dir DIR shell`。[项目代码架构](architecture.md)

选型用同一个工作场景衡量：远程添加一条企业网段的静态路由，确认出口正确后保留变更，失联时自动恢复，换主后能查清这笔请求的结果。优先考虑误改风险、与当前事务模型的匹配程度，其次考虑网工入门成本和脚本维护成本。目前没有首批客户指定要迁移的厂商脚本。下表的产品行为来自官方文档，项目适配和培训成本属于工程判断。

## 三种厂商风格

| 对照对象 | 给同一网段加路由、查状态 | 变更何时生效 | 适合本项目的取舍 |
| --- | --- | --- | --- |
| 华为 VRP，参考 NE 的两阶段模式 | `system-view` 进入视图，静态路由使用 `ip route-static`，运行态使用 `display ip routing-table`。 | 两阶段模式下，`display configuration candidate` 可查待提交内容，`commit` 后生效。设备和版本需分别核对限时试运行能力。 | 视图、`undo` 和提示符能给熟悉华为的团队直接反馈。要支持脚本迁移，还须验证视图切换、参数和默认值。首批客户若明确以华为设备替换为主，应优先重估这一项。[华为 NE 两阶段配置](https://info.support.huawei.com/network/ptmngsys/Web/tsrev_ne/cn/content/ne/10_edesk_vrp_new_or_modified_configuration_cannot_take_effect_v8/edesk_vrp_new_or_modified_configuration_cannot_take_effect_v8_edesk002.html) · [华为路由命令示例](https://info.support.huawei.com/network/ptmngsys/Web/tsrev_security/cn/content/security/22_edesk_users_access_internet_failed/edesk_users_access_internet_failed_edesk003.html) |
| Cisco IOS XE，传统配置模式 | `configure terminal`、`ip route`、`show ip route`，用 `no` 撤销配置。 | 常规命令通常在输入后或退出相应模式时改变 running-config，启动配置可另行保存。支持条件满足时，可用配置归档和限时回滚，随后用 `configure confirm` 确认。 | 命令短，适合已有 IOS 操作手册的团队。若项目采用相似语法，需要特别提示“当前只改草稿”，避免管理员敲完一条命令就开始测试流量。[IOS XE 配置文件](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/system-management/system-management/m_cm-config-files-0.html) · [IOS XE 限时回滚](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/system-management/system-management/m_cm-config-rollback-confirmed-change.html) |
| Cisco IOS XR，作为另一种 Cisco 参照 | 在 `router static` 下进入 `address-family ipv4 unicast`，再写目的前缀和下一跳。 | 编辑目标配置后提交。ASR 9000 的 `commit confirmed 120` 可试运行 120 秒，期限内再用 `commit` 确认。 | 候选、提交历史、地址族层级与企业路由的运维习惯吻合。首版仅配置一条静态路由也需维护模式栈。若主要用户是 XR 运维团队，这是优先备选。[IOS XR 配置管理](https://www.cisco.com/c/en/us/td/docs/iosxr/asr9000/general-administration/command/b-general-administration-command-ios-xr-asr9000/m_yr_conf.html) · [IOS XR 静态路由](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/routing/711x/configuration/guide/b-routing-cg-ncs5500-711x/implementing-static-routes.html) |
| VyOS 1.4 LTS | `set protocols static route 198.51.100.0/24 next-hop 192.0.2.1`。IPv6 使用 `route6`。配置模式中 `run show ip route` 查实际路由。 | `set/delete` 修改工作配置。`commit-confirm 2` 的单位是分钟，期限内用 `confirm` 确认。`save` 保存启动配置。1.4 默认逾期重启至已保存配置，也可配置为在线 reload。 | 一行同时表达动作、配置路径和对象，便于审阅双栈变更及生成差异。代价是命令较长，需要路径补全。本项目已有在线回滚和持久化，采用配置树后仍保留这两项行为。[VyOS 1.4 CLI](https://docs.vyos.io/en/1.4/cli.html) · [VyOS 1.4 静态路由](https://docs.vyos.io/en/1.4/configuration/protocols/static.html) |

**选择理由。** 当前系统一次提交一份配置，适合先编辑、多次比较、一次应用。VyOS 风格可以把终端输入和 JSON 文件映射到同一个服务命令，在两种入口中复用版本、所有权和回滚测试。对于频繁键入长路径的问题，终端提供 Tab 补全、`?` 上下文帮助和当前模式提示符。脚本使用完整命令和结构化结果。厂商配置文件导入需要单独定义支持范围。

## 在 RouterOS 中编辑双栈静态路由

先启动状态目录对应的管理服务，然后在另一个终端打开 shell。目的网段、出口、下一跳和 Linux metric 对应现有静态路由字段。已有配置文件和自动化调用沿用 `routeros --state-dir DIR commit --file PATH --confirm-within 30s`、`confirm ID`、`route show` 和 `status`。[当前 CLI](../src/main.rs) · [路由输入与所有权](superpowers/specs/2026-12-01-dual-stack-static-routes-design.md)

```text
$ routeros --state-dir /var/lib/routeros shell
router> show interfaces wan0
router> show route
router> configure
router(config)> set routing static 198.51.100.0/24 metric 100 via 192.0.2.1 dev wan0
router(config)> set routing static 2001:db8:20::/64 metric 100 via fe80::1 dev wan1
router(config)> compare
router(config)> commit --confirm-within 30s
待确认版本 42，截止时间 1796176830000（Unix 毫秒）
router(config)> run show route
router(config)> confirm 42
```

用 `show interfaces` 列出当前节点的全部接口，包括没有地址的接口。输入 `show interfaces wan0` 只查一个出口。配置模式用 `run show interfaces wan0`。批处理入口是 `routeros --state-dir DIR interface show [NAME]`。成功时均返回 iproute2 JSON 数组。查看 `ifname`、`ifindex`、`mtu` 和链路层地址 `address` 来核对设备。`flags` 中的 `UP` 表示管理员已启用接口，`operstate` 给出当前运行状态。`addr_info` 中的 `family`、`local`、`prefixlen` 分别给出地址族、本机地址和前缀长度。双机部署时，状态目录决定查询哪一台节点。[接口查询实现](../src/interfaces/mod.rs)

- **查什么。** `show route` 查询内核实况，标明地址族、表、前缀、出口、metric 和管理归属。`compare` 展示草稿相对打开时基线的改动。配置模式中的 `run show …` 执行运行态查询。双机模式下 `show ha` 显示节点、任期、应用状态和转发门禁，`show transaction --request-id ID` 展示仲裁决定与本机应用状态，对应批处理 `status --request-id ID`。
- **改什么。** 路由以地址族、主表、前缀和 metric 区分。`delete routing static 198.51.100.0/24 metric 100` 只从草稿移除这个受管条目。保留其他 metric 的条目和未编辑的 JSON 字段。CLI 中 `metric` 表示内核优先级，动态协议的管理距离另设字段。[FRR 对内核 metric 的说明](https://docs.frrouting.org/en/stable-10.4/zebra.html)
- **谁能确认。** 管理服务检查草稿基线、角色和待确认版本。新建会话也可在期限内执行 `confirm 42`，换主沿用原期限。确认成功即持久保存。无人确认时在线回滚。两人从同一基线编辑，先提交者生效后，另一份旧草稿提交时应提示重新读取基线并复核差异。
- **失败怎么查。** 双机模式下，CLI 发送前给出请求标识。备机暂存回执丢失且尚未请求仲裁生效时明确报告失败。仲裁可能已决定而回复丢失时，报告“结果待核实”，可换会话按原请求标识查询。暂存草稿、已生效待确认版本、已确认版本应使用不同的状态文字。[配置复制与限时确认](superpowers/specs/2026-12-01-ha-config-replication-design.md)

在任一模式输入 `?` 可查看命令，输入 `set routing static ?` 可查看路由参数。`discard` 丢弃本会话的草稿并重新读取服务基线。配置模式中有未提交改动时，`exit` 会提示先提交或丢弃。关闭终端会丢弃本地草稿；已提交版本的期限由服务继续执行。通过管道输入多行命令时，第一条出错的命令使进程以失败状态退出。

在交互终端输入 `configu` 后按 Tab，可补为 `configure`，按回车进入配置模式。输入 `set routing static 2001:db8::/64 metric 50` 和一个空格后按 Tab，会列出 `dev` 和 `via`，由管理员选择。Tab 按当前模式补全命令关键字，前缀、接口、版本和确认时长由管理员填写。Ctrl-C 取消当前输入行，保留该会话先前的草稿。管道中应写完整命令，Tab 可用作参数分隔符。

## 验收情况

macOS 和 Linux 伪终端用真实按键检查了候选列表、路由路径补全、取消输入及退出时恢复终端设置。[终端按键用例](../tests/cli/completion.py)

单机 Linux 测试用同时打开的两个 shell 检查草稿隔离、旧版本拒绝、未知 JSON 大整数保留和退出后超时回滚。HA 三进程测试用 IPv4 与 IPv6 探针验证主机提交和换任后的转发，并在新主机上用原版本号确认。运维人员可用性试验和 PVE 跨机实测仍待安排。[单机用例](../tests/linux_static_routes.rs) · [双机用例](../tests/ha/cluster_lab.py)

1. 两位管理员分别编辑同一基线。仅执行 `set/delete` 时，运行路由与另一人的草稿均保持原样。`compare` 准确显示该会话的改动。较旧的草稿提交时不能覆盖已确认的新配置。
2. 用文件和交互命令分别提交等价的双栈静态路由，在独立 Linux 查询中得到相同的受管集合、出口与 metric。已有脚本的 JSON 标准输出、退出码和数字版 `confirm ID` 继续通过原有测试。
3. 限时提交后关闭终端。单机到期自动恢复。双机接管后可从新主按原版本确认，无人确认则到期取回原配置。状态查询可区分“仲裁器已确认”和“本机尚未完整应用”。
4. 对一位熟悉华为或 Cisco 的运维人员，给出同一目标网段、下一跳和出口，请其仅靠内置帮助完成添加、核对与撤销，记录误操作和所需提示。该结果用于决定是否值得增加常用查询别名。

## 配置节点地址与共享网关

在单机的 `routeros --state-dir DIR shell` 中，可以把接口地址和依赖它的路由放进同一份草稿。下面假设出口名为 `wan0`，`198.18.0.254` 是该实验网络上的下一跳。

```text
configure
set interfaces wan0 address 198.18.0.1/24
set interfaces wan0 address 2001:db8:8::1/64
set routing static 203.0.113.0/24 metric 42 via 198.18.0.254 dev wan0
compare
commit --confirm-within 30s
run show interfaces wan0
```

在原期限内使用 `confirm ID`，其中 `ID` 取本次提交返回的待确认版本。删除地址使用相同路径，例如 `delete interfaces wan0 address 198.18.0.1/24`。若仍有路由依赖该地址，在同一草稿中撤下依赖路由。外部修改造成冲突时，先用 `show status` 和 `show interfaces wan0` 核对具体条目。处理现场后用批处理命令 `routeros --state-dir DIR route reconcile` 继续恢复。

双机在当前主机的 shell 中显式指定逻辑节点。下例假设引导时选用节点名 `A` 和 `B`，两端均有接口 `lan0`。

```text
configure
set nodes A interfaces lan0 address 192.0.2.10/24
set nodes B interfaces lan0 address 192.0.2.11/24
set ha virtual-address 192.0.2.1/24 dev lan0
set ha virtual-address 2001:db8:1::1/64 dev lan0
compare
commit --confirm-within 30s
```

文件入口使用 `interface_addresses`。节点和 VIP 两个集合都要提供，省略整个字段会继承已受管地址。单机文件中使用节点键 `local` 和空的 `virtual` 数组。执行 `routeros --state-dir DIR interface address check --file FILE` 可在指定节点读取现场预检。双机正式提交时还会向备机取得持久回执。同一 IP 已占用且前缀或设备不同会报告冲突，需要先安全撤下旧地址后再提交新归属。[完整 JSON 示例与配置语义](superpowers/plans/2026-12-02-interface-addresses-implementation.md)

## 单机双栈 OSPF

部署为管理服务设置 `ROUTEROS_FRR_DIR`，指向该节点已启动的 FRR 守护进程的绝对 socket 目录。单机用 `set protocols ospf router-id 192.0.2.1` 设置 IPv4 实例，用 `set protocols ospf area 0.0.0.0 interface transit0` 启用中转接口；在业务接口的命令末尾加 `passive` 只通告前缀。IPv6 对应的树名为 `ospfv3`。用 `delete protocols ospfv3` 从草稿移除该实例。修改后用 `compare` 核对差异，再执行 `commit --confirm-within 30s` 并按返回的版本号确认。

操作态 `show protocols ospf 198.51.100.7` 或批处理 `protocols show ospf 198.51.100.7` 查看该地址族的实例、邻居、接口、协议路由及给定目的的内核选路。省略目的地址时只查协议状态。

双机模式在当前主机的配置草稿中指定真实节点 ID。例如，`set nodes A protocols ospf router-id 192.0.2.1` 和 `set nodes B protocols ospf router-id 192.0.2.2` 分别配置两端。接口路径同样加上 `nodes A` 或 `nodes B`。登录对应节点执行 `show protocols ospfv3` 查看该节点的运行状态。每台管理服务的 `ROUTEROS_FRR_DIR` 应指向同一网络命名空间内该节点自己的 socket 目录。

从已有单机安装引导双机时，若单机已管理 OSPF，先撤下并确认 `local` 的协议实例，再引导集群并按节点 ID 配置。撤下实例会中断相应邻接，需安排维护窗口。

### 双栈 eBGP

在单机配置模式中，以下命令为一个 IPv4 邻居设置精确的收发清单。IPv6 邻居使用相同命令，填写 IPv6 邻居地址及前缀。两个方向的清单初始均为空。

```text
set protocols bgp local-as 65010
set protocols bgp router-id 192.0.2.1
set protocols bgp neighbor 192.0.2.2 remote-as 65021
set protocols bgp neighbor 192.0.2.2 import 0.0.0.0/0
set protocols bgp neighbor 192.0.2.2 export 198.51.100.0/24
compare
commit --confirm-within 30s
```

使用 `delete protocols bgp neighbor 192.0.2.2 export 198.51.100.0/24` 撤销单条许可。操作模式的 `show protocols bgp neighbor 192.0.2.2` 读取会话、接受和已通告的路由，可追加同地址族的目的地址查询内核下一跳。脚本入口为 `protocols show bgp neighbor ADDRESS [DESTINATION]`。

双机配置使用 `set nodes A protocols bgp …` 和 `set nodes B protocols bgp …`。查询在被连接节点执行，返回 `role`、本机版本和 `publish_permitted`。可分别登录主备核对同一运营商邻居的 `accepted` 与 `advertised`。在 FRR 8.4.4 的默认实例中，邻居地址必须唯一。IPv6 链路本地邻居还须填写 `neighbor fe80::2 interface wan0`。
