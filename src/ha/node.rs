//! 将仲裁决定、双端正文与本机执行结果串成配置事务。只有当前角色可写入或开放转发。
//! 启动及空闲定时器复用恢复流程。时间界限只在本进程内有效，发送意图必须先写盘。
use super::{
    ConfigImage,
    authority::{Command, Decision, ImageRef, Phase, Receipt, Record, Role, Ticket},
    digest,
    replica::Replica,
};
use crate::{
    routes::{desired, linux, recovery::Records},
    service::{EditBase, RouteDraft},
    store::HaSnapshot,
    transaction::Config,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Error, Result},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

mod bgp;
mod protocols;
mod routes;
mod runtime;
mod wan;
pub(crate) use runtime::serve;
#[cfg(test)]
mod tests;

/// 请求标识只用于幂等和查询，管理端、节点端采用同一长度和字符集。
pub fn valid_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}
/// 环境只提供已经绑定的仲裁、备机端点和本地转发执行器。
trait Peers {
    fn decide(&mut self, c: Command) -> Result<Decision>;
    fn replicate(&mut self, t: &Ticket, base: &[u8], bytes: &[u8]) -> Result<Receipt>;
    fn gate(&self, term: u64) -> Result<Box<dyn Gate>>;
    fn standby_gate(&self) -> Result<Box<dyn Gate>>;
}
/// TCP 会话权限只由节点门禁管理。候选主机的 Forwarding 与转发共享内核过期元素。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SessionMode {
    /// 隔离两个方向的受管 TCP，包括已经建立的连接。
    Blocked,
    /// 备机回读拒绝出口后，允许双向 TCP 以维持入站学习。
    Listening,
    /// 主机会话跟随当前转发规则，候选规则在内核中自动到期。
    Forwarding,
}
/// 一次应用期间独占门禁；准备许可与最终放行之间可以安全写入和回读。
trait Gate {
    fn session_state(&self) -> Result<(std::collections::BTreeSet<std::net::IpAddr>, SessionMode)>;
    fn sessions(
        &self,
        peers: &std::collections::BTreeSet<std::net::IpAddr>,
        mode: SessionMode,
    ) -> Result<()>;
    fn reset_sessions(&self, peers: &std::collections::BTreeSet<std::net::IpAddr>) -> Result<()>;
    fn close(&self) -> Result<()>;
    /// 读回独占接线与实际放行规则；节点端仍持有旧任期不代表外侧端口仍接通。
    fn connected(&self) -> Result<bool>;
    fn active(&self, version: Option<u64>) -> Result<bool>;
    fn prepare(&self, term: u64, version: u64, early: Instant) -> Result<()>;
    fn release(&self, term: u64, pending: Option<(u64, Instant)>) -> Result<()>;
}
/// 持久保存下一笔可能改变仲裁结果的命令。登记中断只允许封存，不继续激活。
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Intent {
    id: String,
    command: Command,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Journal {
    arbiter: PathBuf,
    /// 升级时只导入一次本机引导证据；标记就绪后缺少日志不得按空所有权重建。
    #[serde(default)]
    route_state_ready: bool,
    #[serde(default)]
    routes: Option<Records>,
    #[serde(deserialize_with = "Option::deserialize")]
    intent: Option<Intent>,
    /// applying 先于本机变更持久化，applied 在正文核验后持久化并回读。
    #[serde(deserialize_with = "Option::deserialize")]
    applying: Option<ImageRef>,
    #[serde(deserialize_with = "Option::deserialize")]
    applied: Option<ImageRef>,
    /// 保存本机确实完整应用过的版本摘要，用于后续变更后的历史查询。
    #[serde(default)]
    history: BTreeMap<u64, [u8; 32]>,
    /// 即使确认从未到达仲裁器，本机也保留请求标识最初绑定的提交和版本。
    #[serde(default)]
    confirmations: BTreeMap<String, (String, u64)>,
}
impl Journal {
    pub(super) fn new(arbiter: &Path) -> Self {
        Self {
            arbiter: arbiter.into(),
            route_state_ready: false,
            routes: None,
            intent: None,
            applying: None,
            applied: None,
            history: BTreeMap::new(),
            confirmations: BTreeMap::new(),
        }
    }
    /// 旧主离线时内核可能已经撤下 VIP，但未结日志仍可能在恢复中把它加回。
    #[cfg(target_os = "linux")]
    pub(super) fn check_rejoin(
        &self,
        vips: &std::collections::BTreeSet<std::net::IpAddr>,
    ) -> Result<()> {
        let r = self
            .routes
            .as_ref()
            .ok_or_else(|| err("unverified standby address ownership"))?;
        r.validate()?;
        if let Some(a) = &r.addresses
            && a.owned
                .iter()
                .chain(a.journal.iter().flat_map(|j| &j.desired))
                .any(|i| vips.contains(&i.address.cidr.ip))
        {
            return Err(err(
                "standby must finish virtual address recovery before reconnect",
            ));
        }
        Ok(())
    }
    pub(super) fn arbiter(&self) -> &Path {
        &self.arbiter
    }
}

type Shared = Arc<Mutex<Replica>>;
fn lock(r: &Shared) -> Result<MutexGuard<'_, Replica>> {
    r.lock().map_err(|_| Error::other("replica writer stopped"))
}
fn unknown(e: impl std::fmt::Display) -> Error {
    Error::other(format!("结果待核实: {e}"))
}
fn err(s: &str) -> Error {
    Error::other(s)
}

/// 同次任期的两条界限取多次样本的交集。1 毫秒分辨率和 100 ppm 相对漂移计入误差。
#[derive(Clone, Copy)]
struct Bounds {
    early: Instant,
    late: Instant,
}
impl Bounds {
    fn sample(sent: Instant, received: Instant, ms: u64) -> Result<Self> {
        let margin = 2 + ms.div_ceil(10_000);
        Ok(Self {
            early: sent
                .checked_add(Duration::from_millis(ms.saturating_sub(margin)))
                .ok_or_else(|| err("invalid earliest deadline"))?,
            late: received
                .checked_add(Duration::from_millis(ms.saturating_add(margin)))
                .ok_or_else(|| err("invalid latest deadline"))?,
        })
    }
}
/// 文件提交包含整份配置；交互提交只携带打开草稿时的身份和编辑后的路由。
enum Proposal {
    File(Config),
    Routes(RouteDraft),
}

struct Node<P> {
    wan_runtime: crate::wan::runtime::Runtime,
    name: String,
    io: P,
    replica: Shared,
    log: Journal,
    current: Option<Decision>,
    bounds: Option<Bounds>,
    verified: bool,
    /// 只缓存本进程已经核实的放行，换任、启动、任何部分应用均使其失效。
    open: Option<(u64, ImageRef, Option<Instant>)>,
    fault: Option<String>,
    last_error: Option<String>,
}
impl<P: Peers> Node<P> {
    fn new(name: String, io: P, replica: Shared, log: Journal) -> Self {
        Self {
            wan_runtime: Default::default(),
            name,
            io,
            replica,
            log,
            current: None,
            bounds: None,
            verified: false,
            open: None,
            fault: None,
            last_error: None,
        }
    }
    fn save(&mut self, change: impl FnOnce(&mut Journal)) -> Result<()> {
        Self::persist(&self.replica, &mut self.log, &mut self.fault, change)
    }
    fn persist(
        shared: &Shared,
        log: &mut Journal,
        fault: &mut Option<String>,
        change: impl FnOnce(&mut Journal),
    ) -> Result<()> {
        let mut next = log.clone();
        change(&mut next);
        let mut replica = lock(shared)?;
        let store = replica.store();
        // 替换后的持久性未知时冻结本进程，不用旧内存推断内核管理权。
        if let Err(e) = store.save_ha(HaSnapshot::Node, &next) {
            *fault = Some("node journal durability unknown; restart required".into());
            return Err(e.into_io());
        }
        *log = store
            .read_ha(HaSnapshot::Node)
            .inspect_err(|_| *fault = Some("node journal readback failed".into()))?;
        Ok(())
    }
    fn intent(&mut self, id: &str, c: Command) -> Result<()> {
        self.save(|s| {
            if let Command::ConfirmAs {
                request, version, ..
            } = &c
            {
                s.confirmations
                    .insert(id.into(), (request.clone(), *version));
            }
            s.intent = Some(Intent {
                id: id.into(),
                command: c,
            });
        })
    }
    fn owner(&self, d: &Decision) -> Result<()> {
        if d.role.owner.as_ref() != Some(&self.name) {
            return Err(err("node is not the current owner"));
        }
        Ok(())
    }
    /// 只有 Tick 的当前视图可驱动本机写入；历史查询不会替换当前目标。
    fn sample(&mut self) -> Result<Decision> {
        let sent = Instant::now();
        let d = self
            .io
            .decide(Command::Tick)
            .inspect_err(|_| self.verified = false)?;
        let now = Instant::now();
        let mut bounds = d
            .remaining_ms
            .map(|ms| Bounds::sample(sent, now, ms))
            .transpose()?;
        if let (Some(b), Some(old), Some(prior)) = (&mut bounds, self.bounds, &self.current)
            && prior.role == d.role
            && prior.record.as_ref().map(|r| &r.ticket) == d.record.as_ref().map(|r| &r.ticket)
        {
            b.early = b.early.min(old.early);
            b.late = b.late.min(old.late);
        }
        self.bounds = bounds;
        self.verified = true;
        self.current = Some(d.clone());
        Ok(d)
    }
    fn pending(d: &Decision) -> Option<&Record> {
        d.record.as_ref().filter(|r| r.phase == Phase::Pending)
    }
    fn target(d: &Decision) -> ImageRef {
        Self::pending(d).map_or(d.confirmed, |r| r.ticket.candidate)
    }
    fn check(&mut self, role: &Role, target: ImageRef, pending: bool) -> Result<()> {
        let d = self.sample()?;
        if &d.role != role || Self::target(&d) != target || Self::pending(&d).is_some() != pending {
            return Err(err("role or target changed during apply"));
        }
        if pending && self.bounds.is_none_or(|b| Instant::now() >= b.early) {
            return Err(err("confirmation window no longer safe"));
        }
        Ok(())
    }
    fn readback(&self, id: ImageRef) -> Result<()> {
        if let Some(r) = &self.log.routes {
            let replica = lock(&self.replica)?;
            let image = ConfigImage::decode(replica.image(id)?)?;
            wan::verify(r, &image)?;
            protocols::verify(r, id.version, &image.local_protocols(&self.name))?;
            routes::verify(r, id.version, &image.managed)?;
            let primary = self
                .current
                .as_ref()
                .is_some_and(|d| d.role.owner.as_ref() == Some(&self.name));
            routes::verify_addresses(r, id.version, &image.local_addresses(&self.name, primary))?;
        }
        Ok(())
    }
    /// 最终回读发现漂移时立即关门，并留下未完整应用的证据给后续恢复。
    fn verify_active(&mut self, id: ImageRef, gate: &dyn Gate) -> Result<()> {
        if let Err(error) = self
            .readback(id)
            .and_then(|()| self.bgp_ready(id, true, gate))
        {
            self.open = None;
            gate.close()?;
            self.last_error = Some(error.to_string());
            self.save(|s| s.applying = Some(id))?;
            return Err(error);
        }
        Ok(())
    }
    /// 根据本任期的决定写入。在管理进程离线到期路径中，独占接线证明替代在线仲裁采样。
    fn apply(&mut self, id: ImageRef, d: &Decision, gate: &dyn Gate, offline: bool) -> Result<()> {
        let image = ConfigImage::decode(lock(&self.replica)?.image(id)?)?;
        let primary = d.role.owner.as_ref() == Some(&self.name);
        let local_addresses = image.local_addresses(&self.name, primary);
        let local_protocols = image.local_protocols(&self.name);
        let pending = primary && !offline && Self::pending(d).is_some();
        if self.log.applied == Some(id)
            && self.log.applying.is_none()
            && self.log.routes.as_ref().is_none_or(|r| {
                wan::matches(r, &image, pending, id.version)
                    && (pending
                        || r.journal.is_none()
                            && r.ospf.as_ref().is_none_or(|p| p.journal.is_none())
                            && r.addresses.as_ref().is_none_or(|a| a.journal.is_none()))
                    && protocols::verify(r, id.version, &local_protocols).is_ok()
                    && routes::verify_addresses(r, id.version, &local_addresses).is_ok()
                    && routes::verify(r, id.version, &image.managed).is_ok()
            })
        {
            return Ok(());
        }
        if self.log.applying != Some(id) {
            self.save(|s| s.applying = Some(id))?;
        }
        if let Some(mut records) = self.log.routes.clone() {
            let early = self.bounds.map(|b| b.early);
            // 上一版在仲裁已确认、本机尚未转正时，先接受它的写入回执再应用新候选。
            let previous = if pending
                && (records
                    .ospf
                    .as_ref()
                    .and_then(|p| p.journal.as_ref())
                    .is_some_and(|j| j.version == d.confirmed.version)
                    || records
                        .addresses
                        .as_ref()
                        .and_then(|a| a.journal.as_ref())
                        .is_some_and(|j| j.version == d.confirmed.version)
                    || records
                        .journal
                        .as_ref()
                        .is_some_and(|j| j.version == d.confirmed.version))
            {
                Some(ConfigImage::decode(
                    lock(&self.replica)?.image(d.confirmed)?,
                )?)
            } else {
                None
            };
            let io = &mut self.io;
            let mut permit = || {
                if offline {
                    return if gate.connected()? {
                        Ok(())
                    } else {
                        Err(err("exclusive offline role lost"))
                    };
                }
                let sent = Instant::now();
                let actual = io.decide(Command::Tick)?;
                let active = primary && Self::pending(&actual).is_some();
                let target = if primary {
                    Self::target(&actual)
                } else {
                    actual.confirmed
                };
                if actual.role != d.role
                    || actual.confirmed != d.confirmed
                    || target != id
                    || active != pending
                {
                    return Err(err("HA target or role changed before kernel write"));
                }
                if pending
                    && (early.is_none_or(|t| Instant::now() >= t)
                        || actual
                            .remaining_ms
                            .map(|ms| Bounds::sample(sent, Instant::now(), ms))
                            .transpose()?
                            .is_none_or(|b| Instant::now() >= b.early))
                {
                    return Err(err("candidate expired before kernel write"));
                }
                Ok(())
            };
            let mut save = |r: &Records| {
                Self::persist(&self.replica, &mut self.log, &mut self.fault, |s| {
                    s.routes = Some(r.clone())
                })
            };
            if let Some(base) = previous {
                routes::converge(
                    &mut records,
                    d.confirmed.version,
                    &base.managed,
                    (
                        &base.local_addresses(&self.name, primary),
                        &base.local_protocols(&self.name),
                    ),
                    false,
                    &mut save,
                    &mut permit,
                )?;
            }
            routes::converge(
                &mut records,
                id.version,
                &image.managed,
                (&local_addresses, &local_protocols),
                pending,
                save,
                permit,
            )?;
        } else if !image.managed.is_empty()
            || !local_addresses.is_empty()
            || !local_protocols.is_empty()
        {
            return Err(err("missing local route ownership journal"));
        }
        self.apply_wan(&image, id, pending)?;
        // 全量回读失败时保留 applying，不能把部分结果写入历史成功记录。
        self.readback(id)?;
        if image.local_bgp(&self.name).is_some()
            || self.log.routes.as_ref().is_some_and(|r| r.bgp.is_some())
        {
            return Ok(());
        }
        self.finish_apply(id)
    }
    /// 正文和受管会话都完成后才向复制接收者发布版本。
    fn finish_apply(&mut self, id: ImageRef) -> Result<()> {
        if self.log.applying.is_none() && self.log.applied == Some(id) {
            return Ok(());
        }
        self.save(|s| {
            s.history.insert(id.version, id.digest);
            s.applied = Some(id);
            s.applying = None
        })
    }
    fn reconcile(&mut self, d: &Decision) -> Result<()> {
        self.owner(d)?;
        let id = Self::target(d);
        let early = Self::pending(d)
            .map(|_| {
                self.bounds
                    .map(|b| b.early)
                    .ok_or_else(|| err("missing deadline sample"))
            })
            .transpose()?;
        let gate = self.io.gate(d.role.term)?;
        if self.open == Some((d.role.term, id, early))
            && self.log.applied == Some(id)
            && self.log.applying.is_none()
            && early.is_none_or(|e| Instant::now() < e)
            && gate.active(early.map(|_| id.version))?
            && self.readback(id).is_ok()
            && self.bgp_ready(id, true, &*gate).is_ok()
        {
            return Ok(());
        }
        // 同一任期和正文的定时器收紧或确认，只改变内核许可。健康会话无需重新协商。
        let continuous = self.open.is_some_and(|(term, prior, end)| {
            term == d.role.term && prior == id && end.is_none_or(|e| Instant::now() < e)
        }) && self
            .log
            .routes
            .as_ref()
            .and_then(|r| r.bgp.as_ref())
            .is_some_and(|b| b.owned.instance.is_some())
            && gate.active(self.open.and_then(|(_, _, end)| end.map(|_| id.version)))?
            && self.bgp_ready(id, true, &*gate).is_ok();
        self.open = None;
        gate.close()?;
        let peers = self.block_bgp(&*gate, self.instance(id)?.as_ref())?;
        if let Some(end) = early {
            gate.prepare(d.role.term, id.version, end)?;
        }
        self.check(&d.role, id, early.is_some())?;
        self.apply(id, d, &*gate, false)?;
        self.check(&d.role, id, early.is_some())?;
        let end = early.map(|e| e.min(self.bounds.unwrap().early));
        // 若期间仲裁时钟收紧，必须重新核验现有内核元素。
        if end != early {
            gate.prepare(d.role.term, id.version, end.unwrap())?;
        }
        gate.release(d.role.term, end.map(|e| (id.version, e)))?;
        if !gate.active(end.map(|_| id.version))? {
            gate.close()?;
            return Err(err("forwarding gate readback differs"));
        }
        let bgp = if continuous {
            gate.sessions(&self.required_peers(id, true)?, SessionMode::Forwarding)
        } else {
            self.apply_bgp(id, d, &*gate, &peers, true, false)
        };
        if let Err(e) = bgp.and_then(|()| self.finish_apply(id)) {
            gate.close()?;
            return Err(e);
        }
        self.open = Some((d.role.term, id, end));
        Ok(())
    }
    fn probe(&mut self, id: &str) -> Result<Decision> {
        self.io.decide(Command::Probe { id: id.into() })
    }
    /// 清理只处理本节点确实持有的同一票据。正在恢复的本机正文不能被删。
    fn finish_stage(&mut self) -> Result<()> {
        let staged = lock(&self.replica)?.staged().cloned();
        if let Some(t) = staged {
            let d = self.probe(&t.request)?;
            if let Some(r) = d.record
                && r.ticket == t
                && matches!(
                    r.phase,
                    Phase::Confirmed | Phase::Cancelled | Phase::Expired
                )
            {
                let discard = if r.phase == Phase::Confirmed {
                    t.base
                } else {
                    t.candidate
                };
                if self.log.applying.is_none() && self.log.applied != Some(discard) {
                    lock(&self.replica)?.finish(&r)?;
                }
            }
        }
        Ok(())
    }
    /// 权威不可达时只处理连续观察到的窗口。重启后没有本地时间证据。
    fn offline(&mut self) -> Result<()> {
        let Some(d) = self.current.clone() else {
            return Ok(());
        };
        let Some(_) = Self::pending(&d) else {
            return Ok(());
        };
        self.owner(&d)?;
        let Some(b) = self.bounds else { return Ok(()) };
        if Instant::now() < b.early {
            return Ok(());
        }
        let gate = self.io.gate(d.role.term)?;
        if self.open == Some((d.role.term, d.confirmed, None))
            && self.log.applied == Some(d.confirmed)
            && self.readback(d.confirmed).is_ok()
        {
            return Ok(());
        }
        self.open = None;
        gate.close()?;
        if Instant::now() >= b.late && gate.connected()? && self.log.intent.is_none() {
            let peers = self.block_bgp(&*gate, self.instance(d.confirmed)?.as_ref())?;
            self.apply(d.confirmed, &d, &*gate, true)?;
            gate.release(d.role.term, None)?;
            if let Err(e) = self
                .apply_bgp(d.confirmed, &d, &*gate, &peers, true, true)
                .and_then(|()| self.finish_apply(d.confirmed))
            {
                gate.close()?;
                return Err(e);
            }
            self.open = Some((d.role.term, d.confirmed, None));
        }
        Ok(())
    }
    fn tick(&mut self) -> Result<()> {
        self.recover(true)?;
        self.monitor_wan()
            .inspect_err(|e| self.last_error = Some(e.to_string()))
    }
    /// 只有运行中的定时器可用本进程连续观察到的期限执行离线补偿。显式恢复须有当前决定。
    fn recover(&mut self, allow_offline: bool) -> Result<()> {
        let outcome = match &self.fault {
            Some(e) => Err(err(e)),
            None => match self.sample() {
                Ok(d) => self.recover_decision(d),
                Err(e) if allow_offline => self.offline().and(Err(e)),
                Err(e) => Err(e),
            },
        };
        self.last_error = outcome.as_ref().err().map(ToString::to_string);
        outcome
    }
    fn recover_decision(&mut self, d: Decision) -> Result<()> {
        if d.role.owner.as_ref() != Some(&self.name) {
            self.open = None;
            // 已有候选仍待仲裁时，旧主不抢先撤下它。隔离端口和内核许可独立生效。
            if self
                .log
                .routes
                .as_ref()
                .is_none_or(|r| r.addresses.is_none())
                && Self::pending(&d).is_some_and(|r| {
                    self.log
                        .routes
                        .as_ref()
                        .and_then(|s| s.journal.as_ref())
                        .is_some_and(|j| j.version == r.ticket.candidate.version)
                })
            {
                return Ok(());
            }
            let check_bgp = self.log.routes.as_ref().is_some_and(|r| r.bgp.is_some())
                || self.instance(d.confirmed)?.is_some();
            let bgp_ready = !check_bgp
                || self
                    .bgp_ready(d.confirmed, false, &*self.io.standby_gate()?)
                    .is_ok();
            if !bgp_ready
                || self.log.applied != Some(d.confirmed)
                || self.log.applying.is_some()
                || self.readback(d.confirmed).is_err()
                || self.log.routes.as_ref().is_some_and(|r| {
                    r.journal.is_some()
                        || r.ospf.as_ref().is_some_and(|p| p.journal.is_some())
                        || r.addresses.as_ref().is_some_and(|a| a.journal.is_some())
                })
            {
                let gate = self.io.standby_gate()?;
                let now = self.sample()?;
                if now.role != d.role || now.confirmed != d.confirmed {
                    return Err(err("standby target changed"));
                }
                gate.close()?;
                let peers = self.block_bgp(&*gate, self.instance(d.confirmed)?.as_ref())?;
                self.apply(d.confirmed, &d, &*gate, false)?;
                self.apply_bgp(d.confirmed, &d, &*gate, &peers, false, false)?;
                self.finish_apply(d.confirmed)?;
            }
            return self.finish_stage();
        }
        let applying_new_target = self.log.applied != Some(Self::target(&d));
        if matches!(
            self.log.intent.as_ref().map(|i| &i.command),
            Some(Command::Cancel { .. })
        ) {
            self.resolve(&d)?;
            let current = self.sample()?;
            self.reconcile(&current)?;
        } else if let Err(e) = self.reconcile(&d) {
            if let Some(r) = Self::pending(&d)
                && applying_new_target
                && self.bounds.is_some_and(|b| Instant::now() < b.early)
                && self.verified
                && self.fault.is_none()
                && !matches!(
                    self.log.intent.as_ref().map(|i| &i.command),
                    Some(Command::ConfirmAs { .. })
                )
            {
                // 关门后持久记录撤销意图，再以 Pending 为前提撤销。迟到的确认绝不能被覆盖。
                let gate = self.io.gate(d.role.term)?;
                self.open = None;
                gate.close()?;
                let cmd = Command::Cancel {
                    caller: d.role.clone(),
                    request: r.ticket.request.clone(),
                    version: r.ticket.candidate.version,
                    expected: Phase::Pending,
                };
                self.intent(&r.ticket.request, cmd.clone())?;
                self.io.decide(cmd).map_err(unknown)?;
            }
            return Err(e);
        }
        self.resolve(&d)?;
        self.finish_stage()
    }
    /// 重启后只有持久的发送意图可以重试。未激活的登记封存，即使迟到回执仍在路上。
    fn resolve(&mut self, d: &Decision) -> Result<()> {
        let Some(op) = self.log.intent.clone() else {
            return Ok(());
        };
        let commit = match &op.command {
            Command::Activate { receipt, .. } => &receipt.ticket.request,
            Command::ConfirmAs { request, .. }
            | Command::Register { request, .. }
            | Command::Cancel { request, .. } => request,
            _ => return Err(err("invalid node intent")),
        };
        let mut found = self.probe(commit)?;
        if found.record.is_none()
            && let Command::Register { caller, .. } = &op.command
            && caller == &d.role
        {
            found = self.io.decide(op.command.clone())?;
        }
        if let Some(r) = found.record {
            if r.phase == Phase::Registered && r.ticket.origin == d.role {
                self.io.decide(Command::Cancel {
                    caller: d.role.clone(),
                    request: r.ticket.request,
                    version: r.ticket.candidate.version,
                    expected: Phase::Registered,
                })?;
            } else if r.phase == Phase::Pending {
                match &op.command {
                    Command::ConfirmAs { caller, .. } if caller == &d.role => return Ok(()),
                    Command::Cancel { caller, .. } if caller == &d.role => {
                        self.io.decide(op.command)?;
                    }
                    _ => (),
                }
            }
        } else if !matches!(op.command,Command::Register{ref caller,..} if caller!=&d.role) {
            return Err(unknown("missing arbitration evidence"));
        }
        self.save(|s| s.intent = None)
    }
    fn view(&self) -> Value {
        let d = self.current.as_ref();
        let pending = d.and_then(Self::pending);
        let issues = match (self.log.applying, &self.log.routes) {
            (Some(id), Some(r)) => {
                let target =
                    lock(&self.replica).and_then(|replica| ConfigImage::decode(replica.image(id)?));
                match target {
                    Ok(image) => routes::issues(r, &image.managed),
                    Err(e) => vec![json!({"reason":e.to_string()})],
                }
            }
            _ => Vec::new(),
        };
        json!({"mode":"ha","node":self.name,"role":d.map(|d|&d.role),"verified":self.verified,
            "confirmed_version":d.map(|d|d.confirmed.version),"current_version":self.log.applied.filter(|_|self.log.applying.is_none()).map(|i|i.version),
            "application":if self.log.applying.is_some(){"partial"}else if self.log.applied.is_some(){"complete"}else{"unknown"},
            "pending_id":pending.map(|r|r.ticket.candidate.version),"deadline_ms":pending.map(|r|r.ticket.deadline_ms),
            "decision":d.map(|d|d.record.as_ref().map_or(Phase::Confirmed,|r|r.phase)),"applying":self.log.applying.map(|i|i.version),
            "gate":if self.open.is_some_and(|(_,_,e)|e.is_none_or(|e|Instant::now()<e)){"open"}else{"closed"},
            "route_phase":self.log.routes.as_ref().and_then(|r|r.journal.as_ref()).map(|j|j.phase),
            "route_conflicts":issues,
            "bgp_state":self.log.routes.as_ref().and_then(|r|r.bgp.as_ref()).map(|b|b.target()),
            "ospf_state":self.log.routes.as_ref().and_then(|r|r.ospf.as_ref()),
            "address_state":self.log.routes.as_ref().and_then(|r|r.addresses.as_ref()),
            "conflicts":self.fault.as_ref().or(self.last_error.as_ref()).into_iter().collect::<Vec<_>>(),"unresolved_request":self.log.intent.as_ref().map(|op|&op.id)})
    }
    fn request_view(&self, id: &str, record: Option<&Record>, outcome: &str) -> Value {
        let mut v = self.view();
        let applied = record
            .map(|r| r.ticket.candidate)
            .filter(|a| self.log.history.get(&a.version) == Some(&a.digest));
        v["request"] = json!({"id":id,"verified":outcome!="unknown","outcome":outcome,
            "record":record,"applied_here":applied.map(|a|a.version)});
        v
    }
    fn status(&mut self, id: Option<&str>) -> Result<Value> {
        let Some(id) = id else { return Ok(self.view()) };
        if !valid_request_id(id) {
            return Err(err("invalid request ID"));
        }
        let lookup = self.probe(id);
        let record = lookup.ok().and_then(|d| d.record);
        if let Some(r) = &record {
            return Ok(self.request_view(id, Some(r), "recorded"));
        }
        if let Some((commit, _)) = self.log.confirmations.get(id).cloned() {
            let original = self.probe(&commit).ok().and_then(|d| d.record);
            let rejected = original
                .as_ref()
                .is_some_and(|r| matches!(r.phase, Phase::Cancelled | Phase::Expired));
            return Ok(self.request_view(
                id,
                original.as_ref(),
                if rejected { "rejected" } else { "unknown" },
            ));
        }
        Ok(self.request_view(id, None, "unknown"))
    }
    /// 最后一次按请求查询仍须属于当前任期和目标，再核验实际门禁才可报告本机成功。
    fn success(&mut self, id: &str, t: &Ticket, phase: Phase, role: &Role) -> Result<Value> {
        let sent = Instant::now();
        let d = self.probe(id).map_err(unknown)?;
        let record = d
            .record
            .as_ref()
            .filter(|r| r.ticket == *t && r.phase == phase);
        let pending = phase == Phase::Pending;
        if &d.role != role
            || record.is_none()
            || self.log.applied != Some(t.candidate)
            || self.log.applying.is_some()
            || (!pending && d.confirmed != t.candidate)
        {
            return Err(unknown("role, decision or applied version changed"));
        }
        let gate = self.io.gate(role.term).map_err(unknown)?;
        self.verify_active(t.candidate, &*gate).map_err(unknown)?;
        let deadline = d
            .remaining_ms
            .map(|ms| Bounds::sample(sent, Instant::now(), ms))
            .transpose()?;
        if !gate.connected().map_err(unknown)?
            || !gate
                .active(pending.then_some(t.candidate.version))
                .map_err(unknown)?
            || (pending
                && (deadline.is_none_or(|b| Instant::now() >= b.early)
                    || self.bounds.is_none_or(|b| Instant::now() >= b.early)))
        {
            return Err(unknown("candidate permit no longer active"));
        }
        Ok(self.request_view(id, record, "recorded"))
    }
    fn edit_routes(
        &mut self,
        addresses: bool,
        protocols: bool,
        bgp: bool,
        wan: bool,
    ) -> Result<Value> {
        let d = self.sample()?;
        self.owner(&d)?;
        let image = ConfigImage::decode(lock(&self.replica)?.image(d.confirmed)?)?;
        Ok(serde_json::to_value(RouteDraft {
            wan: wan.then(
                || json!({"format":1,"policy":image.wan.as_ref().and_then(|w|w.policy.as_ref())}),
            ),
            base: EditBase {
                version: d.confirmed.version,
                role: Some(d.role),
            },
            protocols: protocols.then(|| {
                let mut nodes = json!(image.protocols.unwrap_or_default());
                if bgp && let Some(all) = image.bgp {
                    for (n, i) in all {
                        nodes[n]["bgp"] = json!(i);
                    }
                }
                json!({"format":1,"nodes":nodes})
            }),
            routes: image.managed,
            addresses: addresses.then(|| image.addresses.unwrap_or_default()),
        })?)
    }
    fn commit(&mut self, id: &str, proposal: Proposal, seconds: u64) -> Result<Value> {
        if !valid_request_id(id) {
            return Err(err("invalid request ID"));
        }
        if self.log.confirmations.contains_key(id) {
            return Err(err("request parameters differ"));
        }
        let ms = seconds
            .checked_mul(1000)
            .filter(|v| *v > 0)
            .ok_or_else(|| err("invalid confirmation window"))?;
        let now = Instant::now();
        Bounds::sample(now, now, ms)?;
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(Error::other)?;
        if wall.as_millis() + u128::from(ms) > u128::from(u64::MAX) {
            return Err(err("confirmation deadline overflow"));
        }

        self.tick()?;
        let d = self.current.clone().unwrap();
        self.owner(&d)?;
        if let Some(r) = self.probe(id)?.record {
            if r.ticket.request != id || r.ticket.seconds != seconds {
                return Err(err("request parameters differ"));
            }
            // 草稿只在最初的基线上解释。基线已被清理时仍可查原请求，不能误报重试成功。
            match proposal {
                Proposal::Routes(draft) => {
                    draft
                        .base
                        .check(r.ticket.base.version, Some(&r.ticket.origin))?;
                    let replica = lock(&self.replica)?;
                    let base = replica.image(r.ticket.base).map_err(|_| {
                        err("original edit baseline unavailable; query request status")
                    })?;
                    let baseline = ConfigImage::decode(base)?;
                    let explicit_wan = draft.wan.is_some();
                    let explicit = draft.protocols.is_some();
                    let addr = draft.addresses.clone().or(baseline.addresses.clone());
                    let (config, managed) =
                        draft.merge(baseline.config.clone(), &baseline.managed)?;
                    let protocols = baseline.resolve_protocols(
                        &config,
                        explicit,
                        &[&self.name, replica.peer()],
                    )?;
                    let bgp =
                        baseline.resolve_bgp(&config, explicit, &[&self.name, replica.peer()])?;
                    let wan = baseline.resolve_wan(
                        &config,
                        explicit_wan,
                        &[&self.name, replica.peer()],
                    )?;
                    if digest(&ConfigImage::encode_wan(
                        &config, &managed, addr, protocols, bgp, wan,
                    )?) != r.ticket.candidate.digest
                    {
                        return Err(err("request parameters differ"));
                    }
                }
                Proposal::File(config) => {
                    if let Ok(bytes) = lock(&self.replica)?.image(r.ticket.candidate)
                        && serde_json::to_vec(&ConfigImage::decode(bytes)?.config)?
                            != serde_json::to_vec(&config)?
                    {
                        return Err(err("request parameters differ"));
                    }
                }
            }
            if matches!(r.phase, Phase::Confirmed | Phase::Pending)
                && self.log.applied == Some(r.ticket.candidate)
                && self.open.is_some_and(|(_, i, _)| i == r.ticket.candidate)
            {
                return self.success(id, &r.ticket, r.phase, &d.role);
            }
            return Err(err(
                "request sealed or no longer applied; query request status",
            ));
        }
        if self.log.intent.is_some()
            || Self::pending(&d).is_some()
            || d.record
                .as_ref()
                .is_some_and(|r| r.phase == Phase::Registered)
        {
            return Err(err("another transaction is unresolved"));
        }
        let base = lock(&self.replica)?.image(d.confirmed)?.to_vec();
        let baseline = ConfigImage::decode(&base)?;
        let explicit_wan = match &proposal {
            Proposal::Routes(d) => d.wan.is_some(),
            Proposal::File(c) => c.contains_key("wan"),
        };
        let (config, addresses, want, explicit) = match proposal {
            Proposal::File(config) => {
                let explicit = config.contains_key("protocols");
                let addr = if config.contains_key(crate::interfaces::address::KEY) {
                    Some(crate::interfaces::address::Intent::parse(&config)?)
                } else {
                    baseline.addresses.clone()
                };
                let want = desired(&config, &baseline.managed)?;
                (config, addr, want, explicit)
            }
            Proposal::Routes(draft) => {
                let explicit = draft.protocols.is_some();
                draft.base.check(d.confirmed.version, Some(&d.role))?;
                let addr = draft.addresses.clone().or(baseline.addresses.clone());
                let (config, want) = draft.merge(baseline.config.clone(), &baseline.managed)?;
                (config, addr, want, explicit)
            }
        };
        if let Some(r) = &self.log.routes {
            routes::preflight(r, &baseline.managed, &want)?;
        }
        if let Some(a) = &addresses {
            a.validate(&self.name, Some(lock(&self.replica)?.peer()))?;
        }
        let protocols = baseline.resolve_protocols(
            &config,
            explicit,
            &[&self.name, lock(&self.replica)?.peer()],
        )?;
        let bgp = baseline.resolve_bgp(
            &config,
            explicit,
            &[&self.name, lock(&self.replica)?.peer()],
        )?;
        let wan = baseline.resolve_wan(
            &config,
            explicit_wan,
            &[&self.name, lock(&self.replica)?.peer()],
        )?;
        let bytes = ConfigImage::encode_wan(&config, &want, addresses, protocols, bgp, wan)?;
        let candidate = ConfigImage::decode(&bytes)?;
        if self.log.routes.is_none() && candidate.bgp.is_some() {
            return Err(err("HA eBGP requires node ownership receipts"));
        }
        if let Some(r) = &self.log.routes {
            routes::verify_addresses(
                r,
                d.confirmed.version,
                &baseline.local_addresses(&self.name, true),
            )?;
            wan::preflight(r, &candidate, &self.name)?;
            protocols::preflight(r, &baseline, &candidate, &self.name)?;
            routes::preflight_addresses(r, &candidate.local_addresses(&self.name, true), &want)?;
        }
        let register = Command::Register {
            caller: d.role.clone(),
            request: id.into(),
            base: d.confirmed,
            candidate: digest(&bytes),
            seconds,
        };
        self.intent(id, register.clone())?;
        let registered = self.io.decide(register).map_err(unknown)?;
        let r = registered
            .record
            .ok_or_else(|| unknown("registration missing"))?;
        if r.phase != Phase::Registered || r.ticket.origin != d.role {
            return Err(unknown("registration changed"));
        }
        let t = r.ticket;
        let receipt = (|| {
            lock(&self.replica)?.stage_image(&t, &base, &bytes)?;
            self.io.replicate(&t, &base, &bytes)
        })();
        let receipt = match receipt {
            Ok(v) if v.node == t.standby && v.ticket == t => v,
            other => {
                // 持久 Register 意图的恢复只会取消，永远不能把迟到回执送去激活。
                let _ = self.resolve(&d);
                return Err(Error::other(format!(
                    "staging failed; request sealed: {}",
                    other
                        .err()
                        .map_or_else(|| "invalid receipt".into(), |e| e.to_string())
                )));
            }
        };
        let activate = Command::Activate {
            caller: d.role.clone(),
            receipt,
        };
        // 注册尚可取消。切断原会话后才能激活限时正文，进程停顿也无法继续使用永久许可。
        if baseline.local_bgp(&self.name).is_some() || candidate.local_bgp(&self.name).is_some() {
            let gate = self.io.gate(d.role.term)?;
            self.block_bgp(&*gate, candidate.local_bgp(&self.name))?;
            self.open = None;
        }
        self.intent(id, activate.clone())?;
        self.io.decide(activate).map_err(unknown)?;
        self.tick().map_err(unknown)?;
        if self.log.applied != Some(t.candidate)
            || !self
                .open
                .is_some_and(|(_, i, e)| i == t.candidate && e.is_some_and(|e| e > Instant::now()))
        {
            return Err(unknown("candidate not fully active"));
        }
        self.success(id, &t, Phase::Pending, &d.role)
    }
    fn confirm(&mut self, id: &str, version: u64) -> Result<Value> {
        if !valid_request_id(id) {
            return Err(err("invalid request ID"));
        }
        if self
            .log
            .confirmations
            .get(id)
            .is_some_and(|(_, v)| *v != version)
        {
            return Err(err("request parameters differ"));
        }
        self.tick()?;
        let d = self.current.clone().unwrap();
        self.owner(&d)?;
        if let Some(r) = self.probe(id)?.record {
            if r.ticket.request == id || r.ticket.candidate.version != version {
                return Err(err("request parameters differ"));
            }
            if r.phase == Phase::Confirmed && self.log.applied == Some(r.ticket.candidate) {
                return self.success(id, &r.ticket, r.phase, &d.role);
            }
            return Err(err("confirmation not applied here; query request status"));
        }
        let r = Self::pending(&d).ok_or_else(|| err("no pending configuration"))?;
        if r.ticket.candidate.version != version
            || self.log.applied != Some(r.ticket.candidate)
            || self.log.applying.is_some()
            || self.log.intent.as_ref().is_some_and(|i| {
                i.id != id || !matches!(i.command,Command::ConfirmAs{version:v,..} if v==version)
            })
        {
            return Err(err(
                "confirmation requires the fully applied pending version",
            ));
        }
        let cmd = Command::ConfirmAs {
            caller: d.role.clone(),
            request: r.ticket.request.clone(),
            version,
            id: id.into(),
        };
        {
            let gate = self.io.gate(d.role.term)?;
            self.check(&d.role, r.ticket.candidate, true)?;
            self.verify_active(r.ticket.candidate, &*gate)?;
            if !gate.connected()?
                || !gate.active(Some(version))?
                || self.bounds.is_none_or(|b| Instant::now() >= b.early)
            {
                return Err(err(
                    "cannot verify active configuration before confirmation",
                ));
            }
            // 门禁锁覆盖最后的核验、意图落盘和发送。仲裁器还会核对请求到达时的原期限。
            self.intent(id, cmd.clone())?;
            self.io.decide(cmd).map_err(unknown)?;
        }
        self.tick().map_err(unknown)?;
        if self.log.applied != Some(r.ticket.candidate)
            || self.open != Some((d.role.term, r.ticket.candidate, None))
            || self
                .current
                .as_ref()
                .is_none_or(|d| d.confirmed != r.ticket.candidate)
        {
            return Err(unknown("confirmation not applied here"));
        }
        self.success(id, &r.ticket, Phase::Confirmed, &d.role)
    }
}
