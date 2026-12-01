# Rust 本地配置事务实施计划

> 执行者按 executing-plans 顺序实施并逐项勾选。若评审指定分任务委派，按 subagent-driven-development 执行。任务 2 依赖任务 1，任务 3 依赖前两项。

**目标**　在 Unix 开发机上运行常驻管理进程与独立 CLI，验证配置提交、限时确认、自动回滚及崩溃恢复。

**架构**　单个 Cargo 包，生成一个 routeros 二进制。serve 子命令持有状态目录和定时器；短生命周期的 commit、confirm、status 子命令通过本地 socket 访问服务。磁盘快照同时表示事务状态和本轮实际应用的配置。

**技术**　Rust 2024 edition、Unix 域套接字、标准库文件锁与时间类型、serde 和 serde_json。以 Cargo.lock 固定实际解析的依赖；无需 PVE 或管理权限。

**规格**　[Rust 本地配置事务设计](../specs/2026-12-01-local-config-transaction-design.md)

## 全局约束

- 在项目根建立 Cargo 包，保留现有 docs 和工作区改动。所有测试使用独立临时目录。
- 同一目录只允许一个写入者。持久化完成后才报告成功。重启沿用绝对截止时间；截止边界回滚优先。
- CLI 退出后定时器仍然运行。测试应从磁盘读取当前配置值，以区分自主回滚与 status 调用触发的回滚。
- 新增运行依赖限于 JSON 编解码所需的 serde、serde_json；命令解析、文件操作和进程测试使用标准库。

## 评审重点

1. 截止瞬间的确认、滞后的旧定时事件及旧编号，见任务 1。
2. 冲突提交和重复确认不会覆盖上一份已确认内容，见任务 1、3。
3. 两个服务争用目录及提交遇到持久化错误，见任务 2。
4. 服务在期限前后重启、时钟后退及损坏快照，见任务 1–3。
5. CLI 已退出或连接未发完整请求时，后台仍按时回滚，见任务 3。

## 任务 1　配置版本、确认和超时

**文件**　Cargo.toml、Cargo.lock、src/main.rs、src/transaction.rs。先建立可构建的包，状态转换测试与实现放在 transaction.rs。

- [x] 用确定的毫秒时间写失败测试。初始版本为 0、内容为空对象。提交 B 后能取到 B；超时后取回初始对象；确认 B 后跨过期限仍为 B。再提交 C，回滚后必须取回 B。
- [x] 定义 State，包括已确认版本及内容、可选待确认变更和已分配的最大编号。当前内容由前两者推导。编号单调递增且跨回滚保留。将提交、确认和到期建模为对同一份 State 的串行转换，传入当前时间以便精确测试。
- [x] 验证配置顶层为 JSON 对象，确认窗口为正整数秒；拒绝非法 JSON、零、负数、时间或编号溢出、未知编号及未到期的冲突提交。失败时不得消耗待确认变更或破坏其回滚版本。
- [x] 用可控时钟覆盖截止前 1 ms、恰好到期、已过期；已确认或已回滚版本的旧定时通知不能影响新版本。覆盖存活进程的单调等待上限，验证墙钟向后调时原定时器仍能使变更过期。
- [x] 运行 cargo test transaction。先记录失败断言，再实现到所有对应断言通过。

## 任务 2　原子快照与单写入者

**文件**　src/store.rs，按需更新 src/main.rs 的模块声明。store 加载、验证和替换任务 1 的 State。

- [x] 先测试首次启动、二次加载、回滚后的编号延续及损坏快照。只有状态文件不存在时初始化。验证持久化内容的版本、编号和截止时间关系，损坏时报告错误并保留现场。
- [x] 状态目录权限限定当前用户，取得独立锁文件的非阻塞排他锁并持有至进程结束。只有取得锁后方可清理上次异常退出留下的 socket 或临时快照。遇到现有不安全目录应返回明确错误。
- [x] 将候选快照写入同目录的私有临时文件，同步文件、原子替换并同步父目录。替换前失败仍可使用原状态；替换后持久化结果不确定时进入故障退出路径，保留磁盘现场供重启核对。
- [x] 覆盖替换前写入失败和替换后目录同步失败，分别断言旧状态有效、服务不得继续接收变更。可在存储层测试内注入故障，无需通过修改用户目录权限触发。
- [x] 运行 cargo test store。跨进程持锁冲突由任务 3 在服务入口验证。

## 任务 3　CLI、定时器及双进程验收

**文件**　src/main.rs、src/service.rs、tests/config_cli.rs。CLI 使用 routeros --state-dir DIR 加子命令；serve、commit --file PATH --confirm-within 30s、confirm ID、status 共用一个入口。状态目录内固定使用 state.json 和 control.sock。

- [x] 先编写独立进程测试。启动 serve 后等待 socket 就绪，分别执行 commit、confirm 和 status；成功输出可解析的 JSON，错误写 stderr 并返回非零。status 至少含当前与已确认版本、待确认编号和绝对截止时间。
- [x] 客户端读取配置文件内容，服务端校验内容与操作。Unix socket 使用一请求一响应的 JSON 帧；用换行分帧，限制未完成帧占用的内存及等待时间。串行处理状态转换；读写停滞的客户端不能阻塞到期检查。目录和 socket 仅允许当前用户访问。
- [x] 服务启动先持锁并核对快照，已过期就持久化回滚后再开始监听。运行中在请求处理前检查到期，同时用独立定时事件唤醒空闲服务；所有变更和回滚经过同一串行持久化路径。只有存储成功才发布新内存状态并应答。
- [x] 提交后退出客户端，保持另一个未发完请求的连接，仅轮询磁盘验证按期恢复旧内容。另测期限内确认后重启仍保留内容、进程强停后在期限前重启只剩原窗口、期限后重启的首个 status 已显示回滚。
- [x] 两个 CLI 同时提交时只有一个成功。用旧编号确认新变更应失败。启动占用同一目录的第二个服务应失败，原进程仍可用。运行损坏快照、丢失客户端响应、非法配置及不可读文件用例，核对退出码和实际配置。
- [x] 运行 cargo test --test config_cli，然后执行 cargo fmt --check、cargo clippy --all-targets -- -D warnings、cargo test --locked 和 cargo build --locked。记录每项结果；收尾检查实际变动文件并清理测试子进程和临时 socket。

## 交付判定

六组设计验收分别由任务 3 的独立回滚、确认后重启、强停恢复，任务 1 与 3 的到期竞争和并发提交，以及任务 2 与 3 的存储故障、单写入者和真实进程测试覆盖。报告附一组可复现的 CLI 调用及对应版本、截止时间和实际配置结果。双机复制、真实网络规则与吞吐指标沿用各自的集成验证计划。

## 本地执行记录

在 macOS、Rust 1.95.0 上执行。格式检查、Clippy（全部目标、警告视为错误）、锁定依赖构建均通过。4 个单元测试和 7 个独立进程测试通过。传输帧上限 1 MiB，配置中的 JSON 值保留数值精度。独立评审发现的断开快照链接、测试目录所有权及大数精度问题已修复，并补测墙钟回拨和目录同步失败的服务错误路径。

可在项目根复现以下过程。STATE 是专用临时目录；最后一条命令停止本次启动的服务。

```sh
STATE=$(mktemp -d /tmp/routeros-demo.XXXXXX)
target/debug/routeros --state-dir "$STATE" serve &
service_pid=$!
while [ ! -S "$STATE/control.sock" ]; do sleep 0.1; done
routerctl() { target/debug/routeros --state-dir "$STATE" "$@"; }
echo '{"office":"primary"}' > "$STATE/office.json"
routerctl commit --file "$STATE/office.json" --confirm-within 30s
routerctl confirm 1
echo '{"office":"temporary"}' > "$STATE/office.json"
routerctl commit --file "$STATE/office.json" --confirm-within 1s
sleep 2
cat "$STATE/state.json"
routerctl status
kill "$service_pid"
```

本次实测第二笔提交的原截止时间为 1796112977324（Unix 毫秒）。CLI 退出后仅检查磁盘，已回到版本 1 的 {"office":"primary"}，最大已分配编号保持为 2，待确认变更为空。随后 status 也返回当前版本与已确认版本均为 1。
