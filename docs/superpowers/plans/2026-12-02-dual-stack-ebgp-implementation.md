# 企业出口双栈 eBGP 实施计划

> 通过本计划后，在当前检出目录从本计划提交创建 `feat/dual-stack-ebgp`。使用 executing-plans，在同一会话内逐项实现、运行测试、自查和提交。

**目标**　通过文件和交互 CLI 管理双栈 eBGP，使企业路由器仅学习允许的外部前缀，仅在获得授权时向指定运营商发布可达的企业前缀。

**架构与技术栈**　Rust 保存策略、配置版本和执行回执。FRR 8.4.4 的 bgpd 与 zebra 负责会话、策略执行和选路。HA 在现有仲裁、端口隔离和转发门禁上增加受管 BGP 会话的独立隔离。沿用 serde、Unix socket、iproute2、nftables 和 Linux 网络命名空间。[评审后的设计规格](../specs/2026-12-02-dual-stack-ebgp-design.md)

## 实施约束与自查重点

默认表、直连邻居、IPv4/IPv6 分别建会话。收发均按邻居精确匹配，空清单拒绝全部。节点状态目录只保存本机回执。每项先运行对应失败用例，记录失败原因，再实施、复跑并检查暂存差异。下列新增用例为计划创建的入口，验收时核对实际运行项数。

| 容易漏测的条件 | 可观察结果 | 任务 |
| --- | --- | --- |
| 旧 CLI 编辑静态路由，或旧格式包含同名 JSON | 保留已管理的另一个协议，历史字段不能授权变更 | 1、4、6 |
| 默认路由和更具体路由同时收到；企业路由被上游同前缀替代 | 精确过滤按地址族独立生效，运营商之间无路由转告 | 2、5 |
| 切换策略引用中途丢失回执，或外部配置引用同名对象 | 恢复能证明归属的变更，保留外部对象，报告未完成项 | 2、3 |
| 配置到期时管理进程停顿，bgpd 仍能发送 | 受管会话由独立机制按期阻断，对端失效时间另行观测 | 6、7 |
| 原主携带旧策略或旧 TCP 会话重接 | 完成隔离、清理和回读后才重建只收不发的邻接 | 6、7 |

### 1. 定义协议输入和旧版本兼容

- [x] 新增 `src/protocols/bgp/mod.rs`，在 `src/protocols/mod.rs` 解析共享的 `protocols.format=1` 信封，再将节点的 `ospf/ospfv3` 与 `bgp` 交给各自模型。BGP 节点目标为 `Instance { local_as, router_id, neighbors }`；邻居以地址及必要的链路作用域标识，包含 `remote_as`、`import`、`export`。清单使用规范化的网络前缀，确定排序，检测重复。实例作为整体替换，缺省继承，显式 `{}` 清除。
- [x] 在服务与 HA 暂存入口拦截尚未接通执行器的显式 BGP 编辑。对无 BGP 的旧文件和 OSPF 保持原有输入语义。验证 AS 能装入 32 位、非零且本地与对端不同，router ID 非零、成员合法，邻居与清单地址族一致。
- [x] `cargo test --locked ebgp_model`。用例断言允许 `::/0` 不包含 `2001:db8::/32`，允许 `/48` 不包含其 `/49`；覆盖节点重复 ID、旧正文、只改 OSPF、清除一个 BGP 实例。确认保护入口返回失败且版本不变后提交。

### 2. 验证 FRR 的策略与支撑路径来源

- [x] 将 OSPF 中有界 VTY 帧、socket 目录与命名空间绑定提取到 `src/protocols/frr.rs`，保留 OSPF API。新增 `src/protocols/bgp/frr.rs`，提供 `read_running()`、`read_peer(peer)` 和按前置状态执行单项变更的入口。读取 bgpd、zebra 现场和受管对象的外部引用；无法解析、不可达、截断均返回具体错误。
- [x] 按邻居和地址族生成精确进出过滤，先安装拒绝策略，显式激活该地址族。出口只允许本地发起且在该邻居清单中的企业前缀。以精确匹配的来源重分发策略约束本地起源，再用逐邻居出站前缀过滤与本地起源条件共同约束对外发布，验证直连、项目写入的 Linux 静态路由、OSPF 两个地址族在 zebra 中的真实来源、下一跳及丢弃路由表现。若某种来源无法可靠区分，先解决归属判定，再开放对应通告；禁止用无条件 network 或放开全部 kernel 路由绕过。FRR 对网络存在性和重分发有独立配置。[FRR 8.4 文档](https://docs.frrouting.org/en/stable-8.4/bgp.html#redistribution)
- [x] 新建 `tests/linux_ebgp.rs` 和 `tests/bgp/lab.py`，复用现有 FRR/命名空间夹具。执行 `cargo test --locked --test linux_ebgp ebgp_policy -- --ignored --test-threads=1`，验证两个运营商、四类来源（包括 BGP）、黑洞和空清单。保存实际 FRR 回读样本，覆盖外部同名策略与其他实例隔离。复跑 `cargo test --locked ospf_frr` 后提交。

### 3. 让单机文件提交支持确认、补偿和重启

- [x] 新增 `src/protocols/bgp/recovery.rs`。本机记录包含绑定、守护进程代次、版本、已确认目标和逐对象写入游标。编排顺序为准备新过滤、绑定引用、读回、清理无引用的旧对象。旧策略与新策略切换期间始终受限。回执丢失只接受操作前或操作后两个现场。重新绑定过滤策略后核对已存在路径的重新评估，覆盖收紧清单时对端撤路和本机删除旧输入。恢复中的外部冲突按邻居、对象和步骤报告。
- [x] 接入 `src/service/protocols.rs`、`src/service.rs`、`src/transaction.rs`、`src/routes/recovery.rs` 的同一事务与原截止时间。协议依赖的地址及路由先到位，撤销时反序。两协议混合提交发生部分失败时分别补偿；成功确认要求运行配置回读一致。守护进程重启后从拒绝出口开始恢复。
- [x] `cargo test --locked ebgp_recovery` 在逐步落盘前后模拟中断、同名外部引用和重复恢复。再运行 `cargo test --locked --test linux_ebgp ebgp_transaction -- --ignored --test-threads=1`，观察真实 bgpd 与 Rust 分别重启、超时、邻居离线和外部改写。确认同一事务中的地址、OSPF 和 BGP 回到原版本后提交。

### 4. 接入交互草稿和运行查询

- [x] 修改 `src/service/edit.rs`、`src/cli/mod.rs`、`src/cli/completion.rs`、`src/main.rs`，新增 `src/cli/bgp.rs`。支持 `set protocols bgp local-as 65010`、`set protocols bgp router-id 192.0.2.1`、`set protocols bgp neighbor 192.0.2.2 remote-as 65020` 及同路径的 `import 0.0.0.0/0`、`export 198.51.100.0/24`。支持逐项 delete、compare 和 HA 节点前缀。草稿发送已编辑部分，与现有客户端的响应形状兼容，必要时新增编辑请求版本。
- [x] 通过 `show protocols bgp neighbor ADDRESS` 和批处理 `protocols show bgp neighbor ADDRESS` 展示会话、配置版本、当前发布权限、实际接收和已通告前缀；可追加业务目的查询内核下一跳。每个状态来自相应节点或 FRR 的观测，回读失败须有明确状态。
- [x] `cargo test --locked --test config_cli ebgp` 验证草稿差异、过期版本、旧客户端继承、脚本错误状态。真实 CLI 测试验证文件和 shell 的规范化结果一致。更新 `docs/cli-style-evaluation.md` 后提交。

### 5. 从运营商侧验收双向业务

- [x] 扩展 `tests/bgp/lab.py`，企业路由器连接两个不同 AS 的运营商和企业业务端。记录初始路由，确保每个探针能区分实际出口和回程；运营商保留按邻居接收的路径和带时间戳的 UPDATE/撤回证据，以捕获两次 RIB 采样之间的短暂误发。
- [x] `cargo test --locked --test linux_ebgp ebgp_forwarding -- --ignored --test-threads=1`。通过产品 CLI 限时提交；两栈分别发送默认、允许、未允许和更具体的网段。先使 B 的同前缀路径有效且可用，再撤企业支撑路径。验证 A 撤路，B 保持输入，清单外从未通告；恢复企业支撑路径后回程可达。IPv6 回滚期间保持 IPv4 探针。保存每个断言对应的观测后提交。

### 6. 复制节点意图，独立隔离 BGP 会话

- [x] 扩展 `src/ha/mod.rs`、`src/ha/replica.rs`、`src/ha/node.rs` 和 `src/ha/node/{runtime,protocols}.rs`。包含受管 BGP（可同时含 OSPF）时才升级正文格式，已有格式 1–3 保持原字节和摘要。旧端无法识别新格式时拒绝暂存。双端预检与复制意图成功后才能生效。运行期发布权只从本机任期、版本、截止时间与转发实况取得。查询或重试请求沿用原身份。
- [x] 在 `src/ha/gate.rs`、`src/ha/gate/fence.rs` 和 `src/ha/bootstrap/control.rs` 增加针对受管邻居会话的内核隔离。覆盖双方发起的 TCP/179、IPv4/IPv6、入站和出站以及已有连接；使用本机 input/output hook。先装隔离并回读，再修改 bgpd。备机仅在出口拒绝并已清除旧连接后放行会话。已确认主机进入候选事务时，原会话也切换为限时许可。候选主机在发送首个允许通告前安装受原截止时间约束的内核许可，合并候选与旧配置的受管端点，防止删改邻居绕开期限。到期且管理进程停顿时由内核阻断会话；恢复确认基线并清理旧 TCP 状态后才重开。已确认主机按仲裁外侧端口硬隔离换任，重接前从隔离态启动。失败保留隔离和可重试的日志。
- [x] `cargo test --locked ebgp_ha` 覆盖正文摘要、旧任期、候选删邻居、备机掉线和新主放行失败。`cargo test --locked --test ha_cluster ebgp_session_fence -- --ignored --test-threads=1` 验证暂停主进程跨期限、重启 bgpd、带旧发送队列重接、备机正常学习，以及无关邻居和 OSPF 继续工作。核对本机阻断与远端失效两类证据后提交。

### 7. 验收 HA 换任并回归

- [x] 新增 `tests/ha/ebgp_lab.py`，在 `tests/ha/cluster_lab.py`、`tests/ha_cluster.rs` 注册。两运营商各自与 A、B 节点独立建邻。确认备机有上游路径但未通告，固定业务下一跳验证其门禁关闭。分别覆盖正常换任、候选跨任期到期和原主停顿后重接。
- [x] `cargo test --locked --test ha_cluster ebgp_takeover -- --ignored --test-threads=1`。对齐任期、外侧端口隔离、转发放行、运营商按邻居收撤记录及双向业务探针。记录协商 Hold Time 和 GR 状态，选择可失效的非零保持时间；以协商计时及夹具观测裕量界定等待，超限即失败。保留旧路径和新路径各自的事件顺序，分别报告本机发布权限和对端可见性。
- [x] 运行 `cargo fmt --check`、`cargo clippy --all-targets --locked -- -D warnings`、`cargo test --locked`。在隔离 Linux 分别对 `linux_ebgp`、`linux_ospf`、`linux_ha_gate`、`linux_ha_routes`、`linux_static_routes`、`ha_cluster` 执行 `cargo test --locked --test <目标> -- --ignored --test-threads=1`，登记实际通过数。用结果更新架构代码树和验收记录，复核整条分支差异后提交。PVE、实体机及 1 秒指标留到专项验收。


## 实施与验收记录

本轮使用隔离 Linux 网络命名空间、FRRouting 8.4.4 和真实 RouterOS CLI。单机拓扑有企业业务主机及两家运营商。双机拓扑有独立仲裁器、主备节点、企业业务端和两家运营商，每个运营商分别与主备建立 IPv4 和 IPv6 会话。

| 验收入口 | 可复查的观测 |
| --- | --- |
| `linux_ebgp::ebgp_policy`、`ebgp_forwarding` | 默认路由、允许网段和更具体前缀分别核对。B 先通告同一企业前缀；企业侧静态路径消失后，A 撤路，企业路由器可经 B 访问该业务地址。指向黑洞或运营商接口的静态路径均未触发对 A 的通告。恢复企业路径后，两栈双向探针成功。运营商 MRT 记录覆盖整个切换窗口。 |
| `linux_ebgp::ebgp_ospf_supporting_paths` | 真实 OSPFv2、OSPFv3 从内侧邻居学到精确前缀，zebra 安装了对应内核路径，运营商收到两条通告。内侧业务接口关闭后，两条通告均撤回。 |
| `linux_ebgp::ebgp_transaction`、`ebgp_interrupted_mixed_transaction` | 文件创建实例，shell 编辑单个前缀。覆盖超时回滚、服务和 bgpd 分别重启、保留外部 router ID。另一次在 FRR 写操作回执落盘期间杀停服务，重启后补偿同一版本的地址、OSPF 和 BGP，再向离线邻居提交和确认。旧客户端提交静态路由保留 BGP，服务拒绝过期草稿。 |
| `ha_cluster::ebgp_session_fence` | 备机 bgpd 离线导致整次提交失败。重启备机 bgpd 后，在禁止通告的同时重新学习上游。候选删除一个 IPv6 邻居后，输入、输出两条内核链仍覆盖它。暂停主机管理进程后，内核元素到期，两栈运营商路径随后失效。同一接口的 OSPF 邻接仍为 Full，两族未登记的源地址均可连到 bgpd 的监听端口。 |
| `ha_cluster::ebgp_takeover` | 分别进行候选期换任与已确认版本换任。外侧端口隔离、任期、保留的确认期限、BGP 实况和业务探针分别取证。旧主进程暂停期间重新接线，受管会话保持隔离，恢复为备机后可以学习。两个运营商均保存按来源邻居区分的 MRT 更新记录。 |

一次暂停实验中，两栈的协商 Hold Time 均为 3 秒，运营商与企业节点的 GR 状态均为 Helper。按轮询时间戳，原截止时间为 `1796209104.887`，观测到内核许可消失为 `1796209104.893`，观测到两栈运营商路径均已撤销为 `1796209107.286`（Unix 秒）。这些时间包含采样延迟。可用下面的命令重复实验并保留本机输出。

```sh
cargo test --locked --test linux_ebgp -- --ignored --test-threads=1 --nocapture
cargo test --locked --test ha_cluster ebgp_ -- --ignored --test-threads=1 --nocapture
```

回归采用 `cargo test --locked`、`cargo fmt --check` 和 `cargo clippy --all-targets --locked -- -D warnings`。Linux 的六组隔离验收分别显式运行 ignored 用例。

| Linux 测试目标 | 通过数 |
| --- | ---: |
| `linux_ebgp` | 5 |
| `ha_cluster` | 28 |
| `linux_ospf` | 3 |
| `linux_ha_gate` | 3 |
| `linux_ha_routes` | 5 |
| `linux_static_routes` | 17 |

自查修复了指回 WAN 的静态路径误通告、备机预检与本机短时读锁竞争，以及清空最后一个 BGP 实例并确认后仍保留空回执的问题。针对清空实例和旧客户端分别复跑了对应场景。OSPF 回归夹具也改为等两张接口均完成 IPv6 地址检测后提交。

本次实验中 bgpd 从空启动配置运行，RouterOS 通过节点绑定的 VTY 应用已确认意图。FRR 8.4.4 在默认实例中按地址识别邻居，链路本地地址须附带接口，同一节点的两个邻居须使用不同地址。生产启动服务、PVE 及实体机部署、万兆负载和 1 秒恢复指标留待专项验收。
