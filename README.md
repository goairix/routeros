# RouterOS

RouterOS 是用 Rust 开发的双栈企业路由系统，面向企业内网互联和多运营商出口。Rust 管理配置版本、限时回滚和双机角色，Linux 内核转发数据包，FRRouting（FRR）负责建立动态路由邻接并选路。

## 已实现的功能

| 功能 | 当前能力 |
| --- | --- |
| 接口与静态路由 | 查询 Linux 接口和路由，配置 IPv4、IPv6 地址及静态路由。提交与外部路由冲突时保留现场，回滚遇到外部改写时报告未恢复条目。 |
| 动态路由 | 企业内网支持骨干区域的 OSPFv2、OSPFv3。企业出口支持双栈 eBGP，按邻居精确匹配收发前缀；企业侧支撑路径消失后撤回通告。 |
| 多 WAN 出口 | 为企业侧新 TCP、UDP 连接选择主备或等权分担。两条线路独立探测 IPv4 和 IPv6，已有连接保持原出口，更具体的静态和动态路由优先。 |
| 配置管理 | 支持 JSON 文件和 VyOS 风格的交互 CLI。管理员可用 `set`、`delete` 编辑草稿，用 `compare` 查看差异。限时提交后按版本确认，超时自动回滚。 |
| 双机配置与接管 | 配置变更须经双端预检和复制。隔离实验已验证显式换主、共享网关地址接管、备机预先学习路由，以及仅主机向运营商发布企业前缀。换主后沿用原确认期限。 |

## 快速开始

需要 Rust 1.89 或更高版本及 Cargo。下面的示例可在 Linux 或 macOS 上体验单机 CLI。实际写入网络配置需要 Linux、iproute2 和相应的网络管理权限。

在项目根目录构建并启动管理进程。状态目录由运行服务的用户独占，权限为 `0700`。

```sh
cargo build --release --locked
mkdir -p -m 700 "$HOME/.local/state/routeros-demo"
./target/release/routeros --state-dir "$HOME/.local/state/routeros-demo" serve
```

保持服务运行，在另一个终端进入同一项目目录，以同一用户查询状态并打开 CLI。

```sh
./target/release/routeros --state-dir "$HOME/.local/state/routeros-demo" status
./target/release/routeros --state-dir "$HOME/.local/state/routeros-demo" shell
```

在 CLI 中试编一条静态路由，查看差异后丢弃草稿。这里的 `wan0` 是示例接口名，整段操作只修改本会话的草稿。

```text
configure
set routing static 198.51.100.0/24 metric 100 via 192.0.2.1 dev wan0
compare
discard
exit
exit
```

在 Linux 实验节点上实际应用配置时，填写现场的接口和下一跳，检查 `compare` 后执行 `commit --confirm-within 30s`。验证连通性后，用 `confirm <版本号>` 确认该次提交。动态路由还需运行相应的 FRR 守护进程，并在启动 RouterOS 服务前将 `ROUTEROS_FRR_DIR` 指向本节点 FRR 的绝对 VTY socket 目录。

### 多 WAN 运维

线路策略需要 Linux 的 iproute2、nftables、conntrack-tools。服务须有管理本机网络和创建校验用网络命名空间的权限，节点的 `net.ipv4.ping_group_range` 需覆盖服务进程的组。每条启用的线路和地址族填写本机出口、源地址、下一跳、三个可应答的目标。IPv6 需两侧运营商均接受企业源前缀并具有回程路由。

已有 A、B 两条线路配置时，可在交互 CLI 将新连接改为等权分担。在配置模式用 `run show wan` 查看各族的可选出口、最近一轮应答和连续计数，再决定是否确认。

```text
configure
set wan mode balance
set wan preferred A
compare
commit --confirm-within 30s
```

批处理查询使用 `routeros --state-dir DIR wan show`。JSON 省略 `wan` 会沿用已确认的策略，显式提交 `{"wan":{"format":1}}` 会停止为新流选路。已有连接结束后自动清理专属表和标记规则。[配置语义和实验条件](docs/superpowers/plans/2026-12-02-dual-stack-multi-wan-implementation.md)

## 测试与验收

```sh
cargo test --locked
```

真实协议与转发测试需要具有网络命名空间管理权限的隔离 Linux 环境。eBGP 验收使用 FRR 8.4.4、iproute2 和 Python 3；双机实验还使用 nftables。可单独运行运营商侧收发策略测试。

```sh
cargo test --locked --test linux_ebgp ebgp_policy -- --ignored --test-threads=1
```

PVE 上已有 NAT 连接保持等组件实验记录。整机自动接管、1 秒业务恢复和万兆吞吐仍待端到端验收。[PVE 实测记录](docs/validation/2026-12-01-pve-ha.md) · [双栈 eBGP 验收记录](docs/superpowers/plans/2026-12-02-dual-stack-ebgp-implementation.md#实施与验收记录)

## 项目文档

- [整体架构、代码目录树与数据流](docs/architecture.md)
- [CLI 风格、命令示例与草稿语义](docs/cli-style-evaluation.md)
- [双机配置复制与限时回滚设计](docs/superpowers/specs/2026-12-01-ha-config-replication-design.md)

## 许可证

本项目采用 [MIT 许可证](LICENSE)。
