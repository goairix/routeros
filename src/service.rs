mod edit;
mod protocols;
mod wan;
use crate::interfaces::{
    address::{self, Intent as AddressIntent},
    recovery as addresses,
};
pub use edit::{EditBase, RouteDraft};

use crate::routes::{
    Backend, Installed,
    linux::{self, Linux},
    recovery::{self, Phase, Records},
};
use crate::{
    store::{SaveError, Store, private_dir},
    transaction::{Config, State},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Error, ErrorKind, Result, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{
        Arc,
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// 单条 JSON 消息的字节上限，不含结尾换行符。
pub const FRAME_LIMIT: usize = 1024 * 1024;
/// 限制读取整帧的总用时，也用于限制阻塞写操作。
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// 同时占用连接处理线程的客户端数量上限。
const MAX_CLIENTS: usize = 32;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
/// 每次本地连接处理一个管理请求。
pub enum Request {
    /// 绑定节点通过私有套接字访问配置仲裁。角色换任始终经过独立的物理隔离流程。
    Decide(Box<crate::ha::authority::Command>),
    /// 只由监听线程写入本机已绑定端点的身份，不能从线路反序列化。
    #[serde(skip)]
    FromNode(String, Box<crate::ha::authority::Command>),
    HaCommit {
        request: String,
        config: Config,
        seconds: u64,
    },
    HaConfirm {
        request: String,
        id: u64,
    },
    Lookup {
        request: String,
    },
    /// 实验仲裁器隔离旧主后换任；返回节点只能在关闭本地门禁后重接端口。
    Promote {
        node: String,
        expected: crate::ha::authority::Role,
    },
    Rejoin {
        node: String,
        expected: crate::ha::authority::Role,
    },
    /// 读取同一份已确认配置的版本、角色和受管路由。不会把未受管的历史 JSON 当作路由。
    EditRoutes,
    /// 返回同一版本的路由与受管地址，旧编辑协议保留原响应形状。
    EditConfig,
    /// 包含已确认协议意图的新编辑协议。
    EditAll,
    /// 可接收 BGP 的编辑协议，旧 EditAll 仍只返回 OSPF。
    EditProtocols,
    /// 带多 WAN 意图的编辑视图。旧版请求保留原响应。
    EditWan,
    WanShow,
    BgpShow {
        peer: std::net::IpAddr,
        destination: Option<std::net::IpAddr>,
    },
    OspfShow {
        family: crate::protocols::ospf::Family,
        destination: Option<std::net::IpAddr>,
    },
    /// 合并草稿前在串行写入者内检查基线。双机请求还须携带用于追查结果的标识。
    CommitRoutes {
        draft: RouteDraft,
        seconds: u64,
        request: Option<String>,
    },
    /// 在当前节点只读预检地址候选。
    AddressCheck {
        config: Config,
    },
    /// 查询版本、待确认编号和确认期限。
    Status,
    /// 查看本机接口和双栈地址；name 缺省时枚举全部接口。
    InterfaceShow {
        name: Option<String>,
    },
    /// 枚举当前命名空间所有路由表。
    RouteShow,
    /// 核对现场并继续上次未能完成的恢复。
    Reconcile,
    /// 仅确认与 id 匹配的变更。
    Confirm {
        id: u64,
    },
    /// 临时应用配置，seconds 指定确认窗口的秒数。
    Commit {
        config: Config,
        seconds: u64,
    },
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Reply {
    /// 连接线程继承节点的网络命名空间，独立完成查询以免阻塞确认或超时回滚。
    #[serde(skip)]
    Interfaces(Option<String>),
    #[serde(skip)]
    BgpView(
        std::net::IpAddr,
        Option<std::net::IpAddr>,
        Option<Box<crate::protocols::bgp::recovery::Records>>,
        u64,
        Option<(crate::ha::authority::Role, bool)>,
    ),
    #[serde(skip)]
    OspfView(
        crate::protocols::ospf::Family,
        Option<std::net::IpAddr>,
        Option<Box<crate::protocols::ospf::recovery::Records>>,
        u64,
    ),
    #[serde(skip)]
    AddressPlan(Config, String, Option<String>, Option<Box<Records>>),
    Inventory(Vec<Installed>),
    Part(String),
    End,
    Ok(Value),
    Err(String),
}

/// 在同一个截止时间内读完一帧，慢客户端分段发送也不会延长等待。
fn read_frame(reader: &mut BufReader<&UnixStream>, budget: Duration) -> Result<Vec<u8>> {
    let end = Instant::now() + budget;
    let mut frame = Vec::new();

    loop {
        let timeout = end
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| Error::new(ErrorKind::TimedOut, "incomplete frame"))?;
        if reader.buffer().is_empty()
            && let Err(e) = reader.get_ref().set_read_timeout(Some(timeout))
        {
            // Darwin can reject setsockopt after the peer closed with unread bytes queued.
            // Drain those bytes without risking an unbounded blocking read.
            if cfg!(target_os = "macos") && e.kind() == ErrorKind::InvalidInput {
                reader.get_ref().set_nonblocking(true)?;
            } else {
                return Err(e);
            }
        }
        let buf = reader.fill_buf()?;
        let n = buf.len();
        if n == 0 {
            return Err(Error::new(ErrorKind::UnexpectedEof, "incomplete frame"));
        }
        let newline = buf[..n].iter().position(|&b| b == b'\n');
        let count = newline.unwrap_or(n);
        if count + frame.len() > FRAME_LIMIT {
            return Err(Error::other("frame exceeds 1 MiB"));
        }
        frame.extend_from_slice(&buf[..count]);
        reader.consume(count + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(frame);
        }
    }
}

fn send_frame(stream: &mut UnixStream, msg: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec(msg)?;
    if bytes.len() > FRAME_LIMIT {
        return Err(Error::other("frame exceeds 1 MiB"));
    }
    // Raw JSON values retain whitespace; remove literal line breaks between tokens.
    // A valid JSON string can contain only escaped line breaks.
    bytes.retain(|b| *b != b'\n');
    bytes.push(b'\n');
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(&bytes)
}

/// 发送一次 CLI 请求；若变更响应丢失，调用方可查询状态核对结果。
pub fn call(dir: &Path, req: Request) -> Result<Value> {
    private_dir(dir)?;
    call_socket(&dir.join("control.sock"), req)
}
pub(crate) fn call_socket(path: &Path, req: Request) -> Result<Value> {
    let mut stream = UnixStream::connect(path)?;
    let mutation = matches!(
        req,
        Request::Commit { .. }
            | Request::HaCommit { .. }
            | Request::HaConfirm { .. }
            | Request::CommitRoutes { .. }
    );
    send_frame(&mut stream, &req).map_err(|e| response_error(e, mutation))?;
    read_response(&stream, mutation)
}

/// 保留同一次 read 中的后续帧；缺失结束帧必须向 CLI 报错。
fn response_error(e: Error, mutation: bool) -> Error {
    if mutation {
        Error::other(format!("结果待核实: {e}"))
    } else {
        e
    }
}
fn read_response(stream: &UnixStream, mutation: bool) -> Result<Value> {
    let mut reader = BufReader::new(stream);
    let mut parts = String::new();
    loop {
        // CLI 的确认/提交要等待多个有界节点 RPC；对端错误仍原样返回。
        let wait = if mutation {
            Duration::from_secs(30)
        } else {
            IO_TIMEOUT
        };
        let frame = read_frame(&mut reader, wait).map_err(|e| response_error(e, mutation))?;
        match serde_json::from_slice(&frame).map_err(|e| response_error(e.into(), mutation))? {
            Reply::Ok(v) if parts.is_empty() => return Ok(v),
            Reply::Err(msg) => return Err(Error::other(msg)),
            Reply::Part(chunk) => parts.push_str(&chunk),
            Reply::End => return Ok(serde_json::from_str(&parts)?),
            _ => return Err(Error::other("unexpected response frame")),
        }
    }
}

/// 小响应沿用原协议；大响应按 UTF-8 边界拆分，结束帧证明整体传输完成。
fn send_response(stream: &mut UnixStream, reply: Reply) -> Result<()> {
    if let Reply::Ok(value) = &reply {
        let text = serde_json::to_string(value)?;
        if text.len() + 16 > FRAME_LIMIT {
            let mut rest = text.as_str();
            while !rest.is_empty() {
                let mut n = rest.len().min(FRAME_LIMIT / 8);
                while !rest.is_char_boundary(n) {
                    n -= 1
                }
                send_frame(stream, &Reply::Part(rest[..n].into()))?;
                rest = &rest[n..];
            }
            return send_frame(stream, &Reply::End);
        }
    }
    send_frame(stream, &reply)
}

type Job = (Request, Sender<Reply>);
/// 将套接字读写交给连接线程，状态变更统一送往串行处理循环。
fn accept_clients(listener: UnixListener, jobs: Sender<Job>, node: Option<String>) -> Result<()> {
    let clients = Arc::new(());
    for conn in listener.incoming() {
        let mut stream = match conn {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            r => r?,
        };
        // 监听线程保留一个引用，每个仍在处理的连接另持一个。
        if Arc::strong_count(&clients) > MAX_CLIENTS {
            continue;
        }
        let slot = clients.clone();
        let jobs = jobs.clone();
        let node = node.clone();
        thread::Builder::new().spawn(move || {
            let _slot = slot;
            let reply = (|| -> Result<Reply> {
                let req =
                    serde_json::from_slice(&read_frame(&mut BufReader::new(&stream), IO_TIMEOUT)?)?;
                let req = match (node, req) {
                    (Some(node), Request::Decide(c)) => Request::FromNode(node, c),
                    (Some(_), _) => return Err(Error::other("node arbitration endpoint required")),
                    (None, req) => req,
                };
                let (tx, rx) = mpsc::channel();
                jobs.send((req, tx)).map_err(Error::other)?;
                let rows = match rx.recv().map_err(Error::other)? {
                    Reply::AddressPlan(config, node, peer, records) => {
                        return crate::interfaces::address::check(
                            &config,
                            &node,
                            peer.as_deref(),
                            records.as_deref(),
                        )
                        .map(Reply::Ok);
                    }
                    Reply::BgpView(peer, d, p, v, grant) => {
                        let mut result = protocols::bgp_view(peer, d, p.as_deref(), v)?;
                        if let Some((role, permitted)) = grant {
                            result["role"] = json!(role);
                            if !permitted {
                                result["publish_permitted"] = json!(false);
                            }
                        }
                        return Ok(Reply::Ok(result));
                    }
                    Reply::OspfView(f, d, p, v) => {
                        return protocols::view(f, d, p.as_deref(), v).map(Reply::Ok);
                    }
                    Reply::Interfaces(name) => crate::interfaces::show(name.as_deref())?,
                    Reply::Inventory(owned) => linux::show(&owned)?,
                    other => return Ok(other),
                };
                Ok(Reply::Ok(Value::Array(rows)))
            })()
            .unwrap_or_else(|e| Reply::Err(e.to_string()));
            let _ = send_response(&mut stream, reply);
        })?;
    }
    Ok(())
}

fn wall_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(Error::other)?
        .as_millis()
        .try_into()
        .map_err(Error::other)
}

fn status(s: &State) -> Value {
    let mut v = json!({"current_version":s.active().id,"confirmed_version":s.confirmed.id,
        "pending_id":s.pending.as_ref().map(|p|p.version.id),
        "deadline_ms":s.pending.as_ref().map(|p|p.deadline_ms)});
    if let Some(records) = &s.routes {
        if let Some(b) = &records.bgp {
            v["bgp_state"] = json!(b.target());
        }
        if let Some(p) = &records.ospf {
            v["ospf_state"] = json!(p);
        }
        if let Some(a) = &records.addresses {
            v["address_confirmed"] = json!(a.owned.iter().map(|i| &i.address).collect::<Vec<_>>());
            v["address_transaction"] = json!(a.journal);
        }
        v["route_phase"] = json!(records.journal.as_ref().map(|j| j.phase));
        v["route_conflicts"] = json!(
            records
                .journal
                .iter()
                .flat_map(|j| j.changes.iter().filter_map(|c| c.conflict.as_ref()))
                .collect::<Vec<_>>()
        );
    }
    v
}

fn verify_addresses(r: &Records) -> Result<()> {
    if let Some(a) = &r.addresses {
        match &a.journal {
            Some(j) => j.verify()?,
            None => addresses::verify(&a.owned)?,
        }
    }
    Ok(())
}
fn verify_routes(owned: &[Installed]) -> Result<()> {
    for i in owned {
        recovery::check(&Linux, &i.route, Some(i))?;
    }
    Ok(())
}

/// 串行协调事务状态、到期检查和快照提交。
struct Manager {
    wan_runtime: crate::wan::runtime::Runtime,
    wan_error: Option<String>,
    writer: Option<UnixListener>,
    route_error: Option<String>,
    ospf_error: Option<String>,
    bgp_error: Option<String>,
    /// 目录同步失败后，内存不能作为继续写入的依据。
    storage_uncertain: bool,
    store: Store,
    state: State,
    // Keep the original monotonic budget even when the wall clock goes backwards.
    budget: Option<(Instant, Duration)>,
}
impl Manager {
    /// 对外监听前先处理停机期间过期的版本。
    fn open(dir: &Path) -> Result<Self> {
        let store = Store::open(dir)?;
        let state = store.load()?;
        let now = wall_ms()?;
        let budget = state.pending.as_ref().map(|p| {
            (
                Instant::now(),
                Duration::from_millis(p.deadline_ms.saturating_sub(now)),
            )
        });
        let mut manager = Self {
            wan_runtime: Default::default(),
            wan_error: None,
            writer: None,
            route_error: None,
            ospf_error: None,
            bgp_error: None,
            storage_uncertain: false,
            state,
            store,
            budget,
        };
        if manager.state.routes.is_some() {
            if let Err(e) = manager.context_ok() {
                manager.route_error = Some(e.to_string());
                manager.budget = None;
            } else if manager
                .state
                .routes
                .as_ref()
                .and_then(|r| r.journal.as_ref())
                .is_some_and(|j| j.phase != Phase::Pending)
            {
                manager.undo_routes()?;
            } else if let Some(r) = &manager.state.routes
                && r.journal.is_none()
            {
                manager.route_error = verify_routes(&r.owned)
                    .and_then(|()| verify_addresses(r))
                    .err()
                    .map(|e| e.to_string());
            }
        }
        manager.expire(now)?;
        Ok(manager)
    }

    /// 在首次写入前占用命名空间锁，同一状态目录内的只读查询无需权限升级。
    fn acquire_routes(&mut self) -> Result<linux::Context> {
        if self.writer.is_none() {
            self.writer = Some(linux::writer_lock()?);
        }
        linux::context()
    }

    fn context_ok(&mut self) -> Result<()> {
        let context = self.acquire_routes()?;
        let Some(r) = self.state.routes.as_ref() else {
            return Ok(());
        };
        if r.context != context {
            if r.wan.is_some()
                || r.ospf.is_some()
                || r.bgp.is_some()
                || !r.context.same_deployment_after_reboot(&context)
                || r.journal.is_some()
                || r.addresses.as_ref().is_some_and(|a| !a.owned.is_empty())
            {
                return Err(Error::other(
                    "routing namespace or boot changed; cannot verify deployment",
                ));
            }
            let mut next = self.state.clone();
            let r = next.routes.as_mut().unwrap();
            r.restore_queue.append(&mut r.owned);
            r.context = context;
            self.persist(next)?;
        }
        // 每次重装前持久化队列已存在。若先前回执丢失，同值外部项也不会被接管。
        while let Some(old) = self
            .state
            .routes
            .as_ref()
            .and_then(|r| r.restore_queue.last())
            .cloned()
        {
            if !linux::interface_ready(&old.route.dev)? {
                return Err(Error::other(format!(
                    "waiting for interface {}",
                    old.route.dev
                )));
            }
            let current = Linux.identify(&old.route)?;
            if old.device.is_none()
                || old.device != current.device
                || old.address != current.address
            {
                return Err(Error::other(format!(
                    "cannot verify restored interface {}",
                    old.route.dev
                )));
            }
            recovery::check(&Linux, &old.route, None)?;
            Linux.change(&current, true)?;
            recovery::check(&Linux, &old.route, Some(&current))?;
            let mut next = self.state.clone();
            let r = next.routes.as_mut().unwrap();
            r.restore_queue.pop();
            r.owned.push(current);
            self.persist(next)?;
        }
        Ok(())
    }

    fn persist(&mut self, state: State) -> Result<()> {
        if let Err(e) = self.store.save(&state) {
            self.storage_uncertain = matches!(e, SaveError::After(_));
            return Err(e.into_io());
        }
        self.state = state;
        Ok(())
    }

    /// 地址与路由日志写入同一快照，保存失败直接停止协调循环。
    fn address_stage(
        &mut self,
        add: bool,
        undo: bool,
        permit: impl FnMut() -> Result<()>,
    ) -> Result<Result<()>> {
        let Some(mut j) = self
            .state
            .routes
            .as_ref()
            .and_then(|r| r.addresses.as_ref())
            .and_then(|a| a.journal.clone())
        else {
            return Ok(Ok(()));
        };
        j.run(
            add,
            undo,
            |progress| {
                self.state
                    .routes
                    .as_mut()
                    .unwrap()
                    .addresses
                    .as_mut()
                    .unwrap()
                    .journal = Some(progress.clone());
                self.store.save(&self.state).map_err(SaveError::into_io)
            },
            permit,
        )
    }
    /// 恢复发生冲突时保留 journal 与待确认版本，防止下一笔配置覆盖证据。
    fn undo_routes(&mut self) -> Result<bool> {
        if let Err(e) = self.context_ok() {
            self.route_error = Some(e.to_string());
            self.budget = None;
            return Ok(false);
        }
        let mut j = self.state.routes.as_ref().unwrap().journal.clone().unwrap();
        j.phase = Phase::RollingBack;
        self.state.routes.as_mut().unwrap().journal = Some(j.clone());
        self.store.save(&self.state).map_err(SaveError::into_io)?;
        let wan_restored = self.wan_stage(true);
        self.wan_error = wan_restored.as_ref().err().map(ToString::to_string);
        let restored = self.address_stage(false, true, || Ok(()))?.is_ok();
        let clean = recovery::rollback(&Linux, &mut j, |progress| {
            self.state.routes.as_mut().unwrap().journal = Some(progress.clone());
            self.store.save(&self.state).map_err(SaveError::into_io)
        })?;
        let restored_bgp = self.bgp_stage(true, || Ok(()))?;
        self.bgp_error = restored_bgp.as_ref().err().map(ToString::to_string);
        let bgp_restored = restored_bgp.is_ok();
        let replay = self.refresh_ospf(false)?;
        let protocols_restored = self.ospf_stage(true, || Ok(()))?.is_ok()
            && !self
                .state
                .routes
                .as_ref()
                .and_then(|r| r.ospf.as_ref())
                .is_some_and(|p| p.replaying());
        if let Err(error) = replay {
            self.ospf_error = Some(error.to_string());
        }
        let withdrawn = bgp_restored
            && protocols_restored
            && self.address_stage(true, true, || Ok(()))?.is_ok();
        let clean = clean && restored && withdrawn && wan_restored.is_ok();
        self.budget = None;
        if !clean {
            self.state
                .routes
                .as_mut()
                .unwrap()
                .journal
                .as_mut()
                .unwrap()
                .phase = Phase::Conflict;
            self.store.save(&self.state).map_err(SaveError::into_io)?;
        }
        if clean {
            let records = self.state.routes.as_mut().unwrap();
            if let Some(w) = &mut records.wan {
                w.pending = None;
                if w.released() {
                    records.wan = None;
                }
            }
            if let Some(b) = &mut records.bgp {
                b.pending = None;
                if b.owned.instance.is_none() {
                    records.bgp = None;
                }
            }
            if let Some(p) = self.state.routes.as_mut().unwrap().ospf.as_mut() {
                p.journal = None;
                if p.owned.is_empty() {
                    self.state.routes.as_mut().unwrap().ospf = None;
                }
            }
            if let Some(a) = &mut self.state.routes.as_mut().unwrap().addresses {
                a.journal = None;
            }
            self.state.routes.as_mut().unwrap().journal = None;
            self.state.pending = None;
            self.route_error = None;
            self.store.save(&self.state).map_err(SaveError::into_io)?;
        }
        Ok(clean)
    }

    fn route_commit(
        &mut self,
        mut config: Config,
        seconds: u64,
        now: u64,
        explicit_addresses: bool,
        edits: (bool, bool),
        draft_routes: Option<Vec<crate::routes::Route>>,
    ) -> Result<Reply> {
        let start = Instant::now();
        let context = match self.acquire_routes() {
            Ok(v) => v,
            Err(e) => return Ok(Reply::Err(e.to_string())),
        };
        let mut next = self.state.clone();
        let (explicit_protocols, explicit_wan) = edits;
        let records = next.routes.get_or_insert_with(|| Records {
            wan: None,
            bgp: None,
            ospf: None,
            addresses: None,
            context: context.clone(),
            format: 1,
            restore_queue: vec![],
            owned: vec![],
            journal: None,
        });
        if records.context != context {
            return Ok(Reply::Err("routing context changed".into()));
        }
        let owned = records.owned.clone();
        let old = owned.iter().map(|i| i.route.clone()).collect::<Vec<_>>();
        let routes = if let Some(routes) = draft_routes {
            routes
        } else {
            let routes = match crate::routes::desired(&config, &old) {
                Ok(r) => r,
                Err(e) => return Ok(Reply::Err(e.to_string())),
            };
            config.insert("routes".into(), serde_json::value::to_raw_value(&routes)?);
            routes
        };
        let (want_addresses, address_state) = if explicit_addresses || records.addresses.is_some() {
            let a = records.addresses.clone().unwrap_or_default();
            let mut inherited = AddressIntent::default();
            inherited.nodes.insert(
                "local".into(),
                a.owned.iter().map(|i| i.address.clone()).collect(),
            );
            let intent = if explicit_addresses {
                match AddressIntent::parse(&config).and_then(|i| {
                    i.validate("local", None)?;
                    Ok(i)
                }) {
                    Ok(i) => i,
                    Err(e) => return Ok(Reply::Err(e.to_string())),
                }
            } else {
                inherited
            };
            config.insert(
                address::KEY.into(),
                serde_json::value::to_raw_value(&intent)?,
            );
            (intent.node_addresses("local").to_vec(), Some(a))
        } else {
            (vec![], None)
        };
        let version = match next.last_id.checked_add(1) {
            Some(v) => v,
            None => return Ok(Reply::Err("version overflow".into())),
        };
        if let Err(e) = wan::prepare(records, &config, version, explicit_wan, &want_addresses) {
            return Ok(Reply::Err(e.to_string()));
        }
        if let Err(e) = protocols::prepare(
            records,
            &mut config,
            version,
            explicit_protocols,
            &want_addresses,
        ) {
            return Ok(Reply::Err(e.to_string()));
        }
        if let Err(e) = next.commit(config, seconds, now) {
            return Ok(Reply::Err(e.to_string()));
        }
        let mut j = match recovery::prepare(&Linux, next.last_id, &owned, &routes) {
            Ok(j) => j,
            Err(e) => return Ok(Reply::Err(e.to_string())),
        };
        if let Some(mut a) = address_state {
            let removed = j
                .changes
                .iter()
                .filter_map(|c| c.before.as_ref().map(|i| i.route.clone()))
                .collect::<Vec<_>>();
            let aj = match a.prepare(next.last_id, &want_addresses, &removed) {
                Ok(j) => j,
                Err(e) => return Ok(Reply::Err(e.to_string())),
            };
            if let Err(e) = aj.check_routes(&routes) {
                return Ok(Reply::Err(e.to_string()));
            }
            a.journal = Some(aj);
            next.routes.as_mut().unwrap().addresses = Some(a);
        }
        let deadline = next.pending.as_ref().unwrap().deadline_ms;
        let expired = || {
            start.elapsed() >= Duration::from_secs(seconds)
                || wall_ms().map_or(true, |v| v >= deadline)
        };
        if expired() {
            return Ok(Reply::Err(
                "confirmation deadline reached during preflight".into(),
            ));
        }
        next.routes.as_mut().unwrap().journal = Some(j.clone());
        self.persist(next)?;
        let permit = || {
            if expired() {
                Err(Error::other("confirmation deadline reached"))
            } else {
                Ok(())
            }
        };
        let mut result = self.address_stage(true, false, permit)?;
        if result.is_ok() {
            result = recovery::apply(
                &Linux,
                &mut j,
                |progress| {
                    self.state.routes.as_mut().unwrap().journal = Some(progress.clone());
                    self.store.save(&self.state).map_err(SaveError::into_io)
                },
                expired,
            )?;
        }
        if result.is_ok() {
            result = self.ospf_stage(false, permit)?;
        }
        if result.is_ok() {
            result = self.bgp_stage(false, permit)?;
        }
        if result.is_ok() {
            result = self.address_stage(false, false, permit)?;
        }
        if result.is_ok() {
            result = self.wan_stage(false);
        }
        let verified = result
            .and_then(|()| verify_routes(&j.desired))
            .and_then(|()| verify_addresses(self.state.routes.as_ref().unwrap()))
            .and_then(|()| protocols::verify(self.state.routes.as_ref().unwrap()));
        if verified.is_err() || expired() {
            let reason = verified
                .err()
                .map_or_else(|| "confirmation deadline reached".into(), |e| e.to_string());
            let clean = self.undo_routes()?;
            return Ok(Reply::Err(format!("{reason}; rollback complete: {clean}")));
        }
        j.phase = Phase::Pending;
        self.state.routes.as_mut().unwrap().journal = Some(j);
        self.store.save(&self.state).map_err(SaveError::into_io)?;
        self.budget = Some((start, Duration::from_secs(seconds)));
        Ok(Reply::Ok(status(&self.state)))
    }
    /// 比较持久化的绝对期限与本次运行的单调计时，任一到期即回滚。
    fn expire(&mut self, now: u64) -> Result<()> {
        if self.storage_uncertain {
            return Err(Error::other("route storage uncertain; restart required"));
        }
        let due = self
            .budget
            .is_some_and(|(start, total)| start.elapsed() >= total);
        if let Some(j) = self.state.routes.as_ref().and_then(|r| r.journal.as_ref()) {
            if j.phase == Phase::Pending
                && self.route_error.is_none()
                && self
                    .state
                    .pending
                    .as_ref()
                    .is_some_and(|p| now >= p.deadline_ms || due)
            {
                self.undo_routes()?;
            }
            return Ok(());
        }
        if self.state.expire(now, due) {
            self.store.save(&self.state).map_err(SaveError::into_io)?;
            self.budget = None;
        }
        Ok(())
    }

    /// 先处理到期，再执行命令；候选状态落盘后才向调用方公布。
    fn handle(&mut self, req: Request) -> Result<Reply> {
        let now = wall_ms()?;
        self.expire(now)?;
        let mut explicit_wan =
            matches!(&req,Request::Commit{config,..} if config.contains_key("wan"));
        if let Request::Commit { config, .. } = &req
            && let Err(e) = crate::wan::edit(config, &["local"])
        {
            return Ok(Reply::Err(e.to_string()));
        }
        let mut explicit_protocols =
            matches!(&req,Request::Commit{config,..} if config.contains_key("protocols"));
        if let Request::Commit { config, .. } = &req
            && let Some(raw) = config.get("protocols")
            && let Err(e) = protocols::check_binding(raw, self.state.routes.as_ref())
        {
            return Ok(Reply::Err(e.to_string()));
        }
        let mut draft_routes = None;
        let mut explicit_addresses =
            matches!(&req,Request::Commit{config,..} if config.contains_key(address::KEY));
        let req = match req {
            Request::WanShow => {
                let mut v = self
                    .wan_runtime
                    .view(self.state.routes.as_ref().and_then(|r| r.wan.as_ref()));
                v["error"] = json!(self.wan_error);
                v["version"] = json!(self.state.active().id);
                return Ok(Reply::Ok(v));
            }
            Request::AddressCheck { config } => {
                return Ok(Reply::AddressPlan(
                    config,
                    "local".into(),
                    None,
                    self.state.routes.clone().map(Box::new),
                ));
            }
            Request::BgpShow { peer, destination } => {
                return Ok(Reply::BgpView(
                    peer,
                    destination,
                    self.state
                        .routes
                        .as_ref()
                        .and_then(|r| r.bgp.clone())
                        .map(Box::new),
                    self.state.active().id,
                    None,
                ));
            }
            Request::OspfShow {
                family,
                destination,
            } => {
                return Ok(Reply::OspfView(
                    family,
                    destination,
                    self.state
                        .routes
                        .as_ref()
                        .and_then(|r| r.ospf.clone())
                        .map(Box::new),
                    self.state.active().id,
                ));
            }
            Request::EditRoutes
            | Request::EditConfig
            | Request::EditAll
            | Request::EditWan
            | Request::EditProtocols => {
                let mut intent = AddressIntent::default();
                if let Some(a) = self
                    .state
                    .routes
                    .as_ref()
                    .and_then(|r| r.addresses.as_ref())
                    && !a.owned.is_empty()
                {
                    intent.nodes.insert(
                        "local".into(),
                        a.owned.iter().map(|i| i.address.clone()).collect(),
                    );
                }
                let routes = self
                    .state
                    .routes
                    .iter()
                    .flat_map(|r| r.owned.iter().chain(&r.restore_queue))
                    .map(|i| i.route.clone())
                    .collect();
                return Ok(Reply::Ok(serde_json::to_value(RouteDraft {
                    wan: matches!(req,Request::EditWan).then(|| json!({"format":1,"policy":self.state.routes.as_ref().and_then(|r|r.wan.as_ref()).and_then(|w|w.confirmed.as_ref())})),
                    base: EditBase {
                        version: self.state.confirmed.id,
                        role: None,
                    },
                    routes,
                    protocols: matches!(req, Request::EditAll | Request::EditWan | Request::EditProtocols).then(
                        || {
                            let r = self.state.routes.as_ref();
                            let mut node = json!(
                                r.and_then(|r| r.ospf.as_ref())
                                    .map(|p| &p.owned)
                                    .cloned()
                                    .unwrap_or_default()
                            );
                            if matches!(req, Request::EditWan | Request::EditProtocols)
                                && let Some(b) = r
                                    .and_then(|r| r.bgp.as_ref())
                                    .and_then(|b| b.owned.instance.as_ref())
                            {
                                node["bgp"] = json!(b);
                            }
                            json!({"format":1,"nodes":{"local":node}})
                        },
                    ),
                    addresses: matches!(
                        req,
                        Request::EditConfig | Request::EditAll | Request::EditWan | Request::EditProtocols
                    )
                    .then_some(intent),
                })?));
            }
            Request::CommitRoutes {
                draft,
                seconds,
                request,
            } => {
                if request.is_some() {
                    return Ok(Reply::Err("HA request sent to standalone service".into()));
                }
                // 同一轮 handle 内比较基线并走原提交流程，中间没有其他写入者。
                explicit_wan = draft.wan.is_some();
                explicit_addresses = draft.addresses.is_some();
                explicit_protocols = draft.protocols.is_some();
                if let Some(p) = &draft.protocols
                    && let Err(e) = serde_json::value::to_raw_value(p)
                        .map_err(Error::other)
                        .and_then(|raw| protocols::check_binding(&raw, self.state.routes.as_ref()))
                {
                    return Ok(Reply::Err(e.to_string()));
                }
                let config = draft
                    .base
                    .check(self.state.confirmed.id, None)
                    .and_then(|()| {
                        let owned = self
                            .state
                            .routes
                            .iter()
                            .flat_map(|r| &r.owned)
                            .map(|i| i.route.clone())
                            .collect::<Vec<_>>();
                        draft.merge(self.state.confirmed.config.clone(), &owned)
                    });
                match config {
                    Ok((config, routes)) => {
                        draft_routes = Some(routes);
                        Request::Commit { config, seconds }
                    }
                    Err(e) => return Ok(Reply::Err(e.to_string())),
                }
            }
            other => other,
        };
        let journal = self.state.routes.as_ref().and_then(|r| r.journal.as_ref());
        match req {
            Request::Decide(_)
            | Request::FromNode(..)
            | Request::HaCommit { .. }
            | Request::HaConfirm { .. }
            | Request::Lookup { .. }
            | Request::Promote { .. }
            | Request::Rejoin { .. } => {
                return Ok(Reply::Err("HA arbiter required".into()));
            }
            Request::Status => {
                let mut v = status(&self.state);
                if let Some(e) = &self.bgp_error {
                    v["bgp_error"] = json!(e);
                }
                if let Some(e) = &self.ospf_error {
                    v["ospf_error"] = json!(e);
                }
                if let Some(err) = &self.route_error {
                    v["route_error"] = json!(err)
                }
                return Ok(Reply::Ok(v));
            }
            Request::InterfaceShow { name } => return Ok(Reply::Interfaces(name)),
            Request::RouteShow => {
                let owned = self
                    .state
                    .routes
                    .as_ref()
                    .filter(|r| linux::context().is_ok_and(|c| c == r.context))
                    .map(|r| {
                        if let Some(j) = &r.journal
                            && j.phase == Phase::Pending
                        {
                            j.desired.clone()
                        } else {
                            r.owned.clone()
                        }
                    })
                    .unwrap_or_default();
                return Ok(Reply::Inventory(owned));
            }
            Request::Reconcile => {
                if self.state.routes.is_none() {
                    return Ok(Reply::Ok(status(&self.state)));
                }
                let phase = journal.map(|j| j.phase);
                if let Err(e) = self.context_ok() {
                    return Ok(Reply::Err(e.to_string()));
                }
                if phase.is_some_and(|p| p != Phase::Pending) {
                    if !self.undo_routes()? {
                        return Ok(Reply::Err("unresolved routes; see status".into()));
                    }
                } else if phase.is_none()
                    && let Err(e) = verify_routes(&self.state.routes.as_ref().unwrap().owned)
                        .and_then(|()| verify_addresses(self.state.routes.as_ref().unwrap()))
                {
                    self.route_error = Some(e.to_string());
                    return Ok(Reply::Err(e.to_string()));
                }
                let pending = self.state.pending.is_some();
                self.refresh_protocols(pending)?;
                if let Some(e) = self.bgp_error.as_ref().or(self.ospf_error.as_ref()) {
                    return Ok(Reply::Err(e.clone()));
                }
                self.route_error = None;
                if self.budget.is_none()
                    && let Some(p) = &self.state.pending
                {
                    self.budget = Some((
                        Instant::now(),
                        Duration::from_millis(p.deadline_ms.saturating_sub(wall_ms()?)),
                    ));
                }
                self.expire(wall_ms()?)?;
                return Ok(Reply::Ok(status(&self.state)));
            }
            _ => (),
        }
        if self.route_error.is_some() || journal.is_some_and(|j| j.phase != Phase::Pending) {
            return Ok(Reply::Err(
                "unresolved routes; see status and route reconcile".into(),
            ));
        }
        let start = Instant::now();
        if let Request::Commit { config, .. } = &req
            && (explicit_wan
                || explicit_protocols
                || explicit_addresses
                || config.contains_key("routes")
                || self.state.routes.is_some())
        {
            let Request::Commit { config, seconds } = req else {
                unreachable!()
            };
            let result = self.route_commit(
                config,
                seconds,
                now,
                explicit_addresses,
                (explicit_protocols, explicit_wan),
                draft_routes,
            );
            if self.state.routes.is_none() {
                self.writer = None;
            }
            return result;
        }
        if let Request::Confirm { id } = &req
            && let Some(j) = journal
            && *id == j.version
        {
            let verify = self
                .state
                .routes
                .as_ref()
                .unwrap()
                .wan
                .as_ref()
                .map_or(Ok(()), |w| w.verify())
                .and_then(|()| protocols::verify(self.state.routes.as_ref().unwrap()))
                .and_then(|()| verify_addresses(self.state.routes.as_ref().unwrap()))
                .and_then(|()| verify_routes(&j.desired))
                .and_then(|()| {
                    for c in &j.changes {
                        if c.after.is_none() {
                            recovery::check(&Linux, c.route(), None)?
                        }
                    }
                    Ok(())
                });
            if let Err(e) = verify {
                return Ok(Reply::Err(e.to_string()));
            }
            self.expire(wall_ms()?)?;
            if !self
                .state
                .routes
                .as_ref()
                .and_then(|r| r.journal.as_ref())
                .is_some_and(|j| j.phase == Phase::Pending)
            {
                return Ok(Reply::Err("confirmation deadline reached".into()));
            }
        }
        let mut candidate = self.state.clone();
        let update = match req {
            Request::EditRoutes
            | Request::EditConfig
            | Request::EditProtocols
            | Request::BgpShow { .. }
            | Request::EditAll
            | Request::OspfShow { .. }
            | Request::CommitRoutes { .. }
            | Request::EditWan
            | Request::WanShow
            | Request::Status
            | Request::AddressCheck { .. }
            | Request::InterfaceShow { .. }
            | Request::RouteShow
            | Request::Reconcile
            | Request::Promote { .. }
            | Request::Decide(_)
            | Request::FromNode(..)
            | Request::HaCommit { .. }
            | Request::HaConfirm { .. }
            | Request::Lookup { .. }
            | Request::Rejoin { .. } => unreachable!(),
            Request::Commit { config, seconds } => candidate.commit(config, seconds, now),
            Request::Confirm { id } => candidate.confirm(id),
        };
        if let Err(e) = update {
            return Ok(Reply::Err(e.to_string()));
        }
        if candidate.pending.is_none()
            && let Some(r) = candidate.routes.as_mut()
            && let Some(j) = r.journal.take()
        {
            if let Some(w) = &mut r.wan
                && let Some((_, p)) = w.pending.take()
            {
                w.confirmed = p;
                if w.released() {
                    r.wan = None;
                }
            }
            if let Some(a) = &mut r.addresses
                && let Some(aj) = a.journal.take()
            {
                a.owned = aj.desired;
            }
            if let Some(b) = r.bgp.as_mut() {
                b.confirm();
                if b.owned.instance.is_none() {
                    r.bgp = None;
                }
            }
            if let Some(p) = r.ospf.as_mut() {
                p.confirm();
                if p.owned.is_empty() {
                    r.ospf = None;
                }
            }
            r.owned = j.desired
        }
        match self.store.save(&candidate) {
            Ok(()) => (),
            Err(SaveError::Before(e)) => return Ok(Reply::Err(e.to_string())),
            Err(e @ SaveError::After(_)) => return Err(e.into_io()),
        }
        self.budget = candidate
            .pending
            .as_ref()
            .map(|p| (start, Duration::from_millis(p.deadline_ms - now)));
        self.state = candidate;
        Ok(Reply::Ok(status(&self.state)))
    }
}

/// 与单机服务共用连接层，仲裁操作只在一个线程中串行执行。
pub(crate) struct ArbiterSocket(mpsc::Receiver<Job>);
impl ArbiterSocket {
    pub(crate) fn bind(dir: &Path, store: &Store) -> Result<Self> {
        Ok(Self(listen(dir, store)?))
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn cluster(dir: &Path, store: &Store, nodes: &[String; 2]) -> Result<Self> {
        let (tx, rx) = mpsc::channel();
        start_listener(dir, store, "control.sock", None, tx.clone())?;
        for (i, n) in nodes.iter().enumerate() {
            start_listener(
                dir,
                store,
                &format!("node-{i}.sock"),
                Some(n.clone()),
                tx.clone(),
            )?;
        }
        Ok(Self(rx))
    }
    /// 有界等待让节点在没有管理连接时继续处理原确认期限。
    pub(crate) fn poll_node(
        &self,
        wait: Duration,
        handle: impl FnOnce(Request) -> Result<Reply>,
    ) -> Result<()> {
        match self.0.recv_timeout(wait) {
            Ok((request, response)) => {
                let reply = match request {
                    Request::InterfaceShow { name } => Reply::Interfaces(name),
                    other => handle(other).unwrap_or_else(|e| Reply::Err(e.to_string())),
                };
                let _ = response.send(reply);
                Ok(())
            }
            Err(RecvTimeoutError::Timeout) => Ok(()),
            Err(RecvTimeoutError::Disconnected) => Err(Error::other("management listener stopped")),
        }
    }
    pub(crate) fn serve(self, mut handle: impl FnMut(Request) -> Result<Value>) -> Result<()> {
        for (request, response) in self.0 {
            let reply = handle(request)
                .map(Reply::Ok)
                .unwrap_or_else(|e| Reply::Err(e.to_string()));
            let _ = response.send(reply);
        }
        Err(Error::other("arbiter listener stopped"))
    }
}

/// 单机与仲裁器共用私有管理套接字、连接数限制和逐帧超时。
fn listen(dir: &Path, store: &Store) -> Result<mpsc::Receiver<Job>> {
    let (tx, rx) = mpsc::channel();
    start_listener(dir, store, "control.sock", None, tx)?;
    Ok(rx)
}
fn start_listener(
    dir: &Path,
    store: &Store,
    name: &str,
    node: Option<String>,
    tx: Sender<Job>,
) -> Result<()> {
    store.remove_socket(name)?;
    let path = dir.join(name);
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    thread::Builder::new().spawn(move || {
        if let Err(e) = accept_clients(listener, tx, node) {
            eprintln!("socket listener failed: {e}")
        }
    })?;
    Ok(())
}

/// 运行单机写入者，即使所有 CLI 均已退出也检查待确认版本。
pub fn serve(dir: &Path) -> Result<()> {
    if crate::ha::bootstrap::candidate_node(dir)? {
        return crate::ha::node::serve(dir);
    }
    let mut manager = Manager::open(dir)?;
    let rx = listen(dir, &manager.store)?;
    let mut next_protocol_check = Instant::now();
    loop {
        manager.expire(wall_ms()?)?;
        let wan_active = manager
            .state
            .routes
            .as_ref()
            .and_then(|r| r.wan.as_ref())
            .is_some_and(|w| w.target().is_some() || w.writing.is_some() || w.installed.draining)
            && manager.route_error.is_none();
        let wan_active = wan_active
            && manager
                .state
                .routes
                .as_ref()
                .and_then(|r| r.journal.as_ref())
                .is_none_or(|j| j.phase == Phase::Pending);
        if wan_active {
            manager.wan_error = manager.wan_stage(false).err().map(|e| e.to_string());
        }
        let monitoring = manager
            .state
            .routes
            .as_ref()
            .is_some_and(|r| r.ospf.is_some() || r.bgp.is_some())
            && manager.route_error.is_none();
        if monitoring && Instant::now() >= next_protocol_check {
            let pending = manager
                .state
                .routes
                .as_ref()
                .and_then(|r| r.journal.as_ref())
                .is_some_and(|j| j.phase == Phase::Pending);
            if pending || manager.state.pending.is_none() {
                manager.refresh_protocols(pending)?;
            }
            next_protocol_check = Instant::now() + Duration::from_secs(1);
        }
        let job = match manager.budget {
            Some((start, total)) => {
                // 周期性复查墙钟，以便系统时间向前调整时及时处理绝对截止时间。
                let wait = total
                    .saturating_sub(start.elapsed())
                    .min(Duration::from_millis(if wan_active { 75 } else { 250 }));
                match rx.recv_timeout(wait) {
                    Ok(job) => job,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => {
                        return Err(Error::other("listener stopped"));
                    }
                }
            }
            None if wan_active => match rx.recv_timeout(Duration::from_millis(75)) {
                Ok(j) => j,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(e) => return Err(Error::other(e)),
            },
            None if monitoring => {
                match rx.recv_timeout(next_protocol_check.saturating_duration_since(Instant::now()))
                {
                    Ok(job) => job,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(e) => return Err(Error::other(e)),
                }
            }
            None => rx.recv().map_err(Error::other)?,
        };
        let (req, response) = job;
        let reply = manager.handle(req)?;
        let _ = response.send(reply);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn response_requires_end_frame_and_preserves_coalesced_and_large_frames() {
        let (mut w, r) = UnixStream::pair().unwrap();
        w.write_all(b"{\"Part\":\"[1,\"}\n{\"Part\":\"2]\"}\n\"End\"\n")
            .unwrap();
        assert_eq!(read_response(&r, false).unwrap(), json!([1, 2]));
        w.write_all(b"{\"Part\":\"[]\"}\n").unwrap();
        drop(w);
        assert!(read_response(&r, false).is_err());
        let (mut w, r) = UnixStream::pair().unwrap();
        let big = json!("网".repeat(FRAME_LIMIT / 2));
        let reply = Reply::Ok(big.clone());
        let writer = thread::spawn(move || send_response(&mut w, reply));
        assert_eq!(read_response(&r, false).unwrap(), big);
        writer.join().unwrap().unwrap();
    }

    #[test]
    fn monotonic_timer_survives_clock_rewind_and_uncertain_save_stops_processing() {
        let dir = std::env::temp_dir().join(format!("routeros-manager-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let mut manager = Manager::open(&dir).unwrap();
        let old_wall = wall_ms().unwrap();
        let commit = || Request::Commit {
            config: Config::new(),
            seconds: 1,
        };
        assert!(matches!(manager.handle(commit()).unwrap(), Reply::Ok(_)));
        thread::sleep(Duration::from_millis(1010));
        manager.expire(old_wall - 10_000).unwrap();
        assert!(manager.store.load().unwrap().pending.is_none());

        // handle returns a fatal I/O error to the serving loop, not a recoverable CLI reply.
        manager.store.fail_directory_sync = true;
        assert!(manager.handle(commit()).is_err());
        assert_eq!(manager.state.active().id, 0);
        drop(manager);
        let recovered = Manager::open(&dir).unwrap();
        assert_eq!(recovered.state.active().id, 2);
        drop(recovered);
        fs::remove_dir_all(dir).unwrap();
    }
}
