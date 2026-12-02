//! 将仲裁决定、双端正文与本机执行结果串成配置事务。只有当前角色可写入或开放转发。
//! 启动及空闲定时器复用恢复流程。时间界限只在本进程内有效，发送意图必须先写盘。
use super::{
    ConfigImage,
    authority::{Command, Decision, ImageRef, Phase, Receipt, Record, Role, Ticket},
    digest,
    replica::Replica,
};
use crate::{store::HaSnapshot, transaction::Config};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::{Error, Result},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

mod runtime;
pub(crate) use runtime::serve;
#[cfg(test)]
mod tests;

/// 环境只提供已经绑定的仲裁、备机端点和本地转发执行器。
trait Peers {
    fn decide(&mut self, c: Command) -> Result<Decision>;
    fn replicate(&mut self, t: &Ticket, base: &[u8], bytes: &[u8]) -> Result<Receipt>;
    fn gate(&self, term: u64) -> Result<Box<dyn Gate>>;
}
/// 一次应用期间独占门禁；准备许可与最终放行之间可以安全写入和回读。
trait Gate {
    fn close(&self) -> Result<()>;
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
    intent: Option<Intent>,
    /// applying 先于本机变更持久化，applied 在正文核验后持久化并回读。
    applying: Option<ImageRef>,
    applied: Option<ImageRef>,
}
impl Journal {
    pub(super) fn new(arbiter: &Path) -> Self {
        Self {
            arbiter: arbiter.into(),
            intent: None,
            applying: None,
            applied: None,
        }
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
struct Node<P> {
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
        let mut next = self.log.clone();
        change(&mut next);
        let mut replica = lock(&self.replica)?;
        let store = replica.store();
        // 即使替换后目录同步失败也不能沿用旧内存继续工作。
        if let Err(e) = store.save_ha(HaSnapshot::Node, &next) {
            self.fault = Some("node journal durability unknown; restart required".into());
            return Err(e.into_io());
        }
        self.log = store
            .read_ha(HaSnapshot::Node)
            .inspect_err(|_| self.fault = Some("node journal readback failed".into()))?;
        Ok(())
    }
    fn intent(&mut self, id: &str, c: Command) -> Result<()> {
        self.save(|s| {
            s.intent = Some(Intent {
                id: id.into(),
                command: c,
            })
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
    /// 第五项支持无路由的配置正文；真实受管条目需要第六项的内核执行器。
    fn usable(bytes: &[u8]) -> Result<()> {
        if !ConfigImage::decode(bytes)?.managed.is_empty() {
            return Err(err("HA route executor not ready"));
        }
        Ok(())
    }
    fn apply(&mut self, id: ImageRef) -> Result<()> {
        let bytes = lock(&self.replica)?.image(id)?.to_vec();
        Self::usable(&bytes)?;
        if self.log.applied == Some(id) && self.log.applying.is_none() {
            return Ok(());
        }
        self.save(|s| s.applying = Some(id))?;
        // 本阶段无内核路由变更，持久指针选择已按摘要回读的完整配置正文。
        self.save(|s| {
            s.applied = Some(id);
            s.applying = None
        })?;
        if self.log.applied != Some(id) || digest(lock(&self.replica)?.image(id)?) != id.digest {
            return Err(err("applied image readback mismatch"));
        }
        Ok(())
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
        {
            return Ok(());
        }
        self.open = None;
        gate.close()?;
        if let Some(end) = early {
            gate.prepare(d.role.term, id.version, end)?;
        }
        self.check(&d.role, id, early.is_some())?;
        self.apply(id)?;
        self.check(&d.role, id, early.is_some())?;
        let end = early.map(|e| e.min(self.bounds.unwrap().early));
        // 若期间仲裁时钟收紧，必须重新核验现有内核元素。
        if end != early {
            gate.prepare(d.role.term, id.version, end.unwrap())?;
        }
        gate.release(d.role.term, end.map(|e| (id.version, e)))?;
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
                if self.log.applying.is_none()
                    && (self.log.applied != Some(discard)
                        || d.role.owner.as_ref() != Some(&self.name))
                {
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
        let Some(r) = Self::pending(&d) else {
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
        {
            return Ok(());
        }
        self.open = None;
        gate.close()?;
        if Instant::now() >= b.late
            && r.ticket.origin == d.role
            && self.log.intent.is_none()
            && self.log.applying.is_none()
        {
            self.apply(d.confirmed)?;
            gate.release(d.role.term, None)?;
            self.open = Some((d.role.term, d.confirmed, None));
        }
        Ok(())
    }
    fn tick(&mut self) -> Result<()> {
        let outcome = self.recover();
        self.last_error = outcome.as_ref().err().map(ToString::to_string);
        outcome
    }
    fn recover(&mut self) -> Result<()> {
        if let Some(e) = &self.fault {
            return Err(err(e));
        }
        let d = match self.sample() {
            Ok(d) => d,
            Err(e) => {
                self.offline()?;
                return Err(e);
            }
        };
        if d.role.owner.as_ref() != Some(&self.name) {
            self.open = None;
            return self.finish_stage();
        }
        if matches!(
            self.log.intent.as_ref().map(|i| &i.command),
            Some(Command::Cancel { .. })
        ) {
            self.resolve(&d)?;
            let current = self.sample()?;
            self.reconcile(&current)?;
        } else if let Err(e) = self.reconcile(&d) {
            if let Some(r) = Self::pending(&d)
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
            } else if r.phase == Phase::Pending && matches!(op.command, Command::ConfirmAs { .. }) {
                return Ok(());
            } else if r.phase == Phase::Pending
                && let Command::Cancel { .. } = op.command
            {
                self.io.decide(op.command)?;
            }
        } else if matches!(op.command,Command::Register{ref caller,..} if caller==&d.role) {
            return Err(err("registration still unknown"));
        }
        self.save(|s| s.intent = None)
    }
    fn view(&self) -> Value {
        let d = self.current.as_ref();
        let pending = d.and_then(Self::pending);
        json!({"mode":"ha","role":d.map(|d|&d.role),"verified":self.verified,
            "confirmed_version":d.map(|d|d.confirmed.version),"current_version":self.log.applied.map(|i|i.version),
            "pending_id":pending.map(|r|r.ticket.candidate.version),"deadline_ms":pending.map(|r|r.ticket.deadline_ms),
            "decision":d.and_then(|d|d.record.as_ref()).map(|r|r.phase),"applying":self.log.applying.map(|i|i.version),
            "gate":if self.open.is_some_and(|(_,_,e)|e.is_none_or(|e|Instant::now()<e)){"open"}else{"closed"},
            "conflicts":self.fault.as_ref().or(self.last_error.as_ref()).into_iter().collect::<Vec<_>>(),"unresolved_request":self.log.intent.as_ref().map(|op|&op.id)})
    }
    fn status(&mut self, id: Option<&str>) -> Result<Value> {
        let mut v = self.view();
        if let Some(id) = id {
            let found = self.probe(id);
            let record = found.as_ref().ok().and_then(|d| d.record.as_ref());
            v["request"] = json!({"id":id,"verified":record.is_some(),"record":record,
                "applied_here":record.and_then(|r|self.log.applied.filter(|a|self.log.applying.is_none() && *a==r.ticket.candidate)).map(|a|a.version)});
        }
        Ok(v)
    }
    fn commit(&mut self, id: &str, config: Config, seconds: u64) -> Result<Value> {
        if config.contains_key("routes") {
            return Err(err("HA route executor not ready"));
        }
        if seconds
            .checked_mul(1000)
            .is_none_or(|v| v == 0 || v > u64::MAX / 2)
        {
            return Err(err("invalid confirmation window"));
        }
        let bytes = ConfigImage::encode(&config, &[])?;
        self.tick()?;
        let d = self.current.clone().unwrap();
        self.owner(&d)?;
        if let Some(r) = self.probe(id)?.record {
            if r.ticket.request != id
                || r.ticket.candidate.digest != digest(&bytes)
                || r.ticket.seconds != seconds
            {
                return Err(err("request parameters differ"));
            }
            if matches!(r.phase, Phase::Confirmed | Phase::Pending)
                && self.log.applied == Some(r.ticket.candidate)
                && self.open.is_some_and(|(_, i, _)| i == r.ticket.candidate)
            {
                return self.status(Some(id));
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
        Self::usable(&base)?;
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
                    "staging failed; request sealed: {:?}",
                    other.err()
                )));
            }
        };
        let activate = Command::Activate {
            caller: d.role,
            receipt,
        };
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
        self.status(Some(id))
    }
    fn confirm(&mut self, id: &str, version: u64) -> Result<Value> {
        self.tick()?;
        let d = self.current.clone().unwrap();
        self.owner(&d)?;
        if let Some(r) = self.probe(id)?.record {
            if r.ticket.request == id || r.ticket.candidate.version != version {
                return Err(err("request parameters differ"));
            }
            if r.phase == Phase::Confirmed && self.log.applied == Some(r.ticket.candidate) {
                return self.status(Some(id));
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
        self.intent(id, cmd.clone())?;
        self.check(&d.role, r.ticket.candidate, true)?;
        self.io.decide(cmd).map_err(unknown)?;
        self.tick().map_err(unknown)?;
        if self.log.applied != Some(r.ticket.candidate)
            || self
                .current
                .as_ref()
                .is_none_or(|d| d.confirmed != r.ticket.candidate)
        {
            return Err(unknown("confirmation not applied here"));
        }
        self.status(Some(id))
    }
}
