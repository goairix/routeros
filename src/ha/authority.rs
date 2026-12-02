//! 双机的单写入者。节点正文与转发隔离由调用层负责，此处只发布持久决定。
mod clock;
use crate::store::{HaSnapshot, SaveError, Store};
use clock::Window;
pub use clock::{BootContinuity, ClockSample};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    io::{Error, Result},
};

/// 集群内的授权身份。无主只出现在引导后的任期 0。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub cluster: String,
    pub term: u64,
    pub owner: Option<String>,
}

/// 版本号与原始正文的 SHA-256 必须同时匹配。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageRef {
    pub version: u64,
    pub digest: [u8; 32],
}

/// 登记时固定的复制票据。换任和重放均沿用原期限和登记任期。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub origin: Role,
    pub standby: String,
    pub request: String,
    pub base: ImageRef,
    pub candidate: ImageRef,
    pub seconds: u64,
    /// 绝对截止时刻（Unix 毫秒），到达该时刻即过期。
    pub deadline_ms: u64,
}

/// 节点层须从绑定的备机端点取得持久回执，再交仲裁器匹配票据全文。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub node: String,
    pub ticket: Ticket,
}

/// 一个请求最多进入一个终态。只有 Pending 允许新主继承候选。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// 仅预留编号。
    Registered,
    /// 双份正文就绪，已准许在原窗口内应用。
    Pending,
    Confirmed,
    Cancelled,
    Expired,
}
impl Phase {
    fn live(self) -> bool {
        matches!(self, Self::Registered | Self::Pending)
    }
}

/// 同一请求的不可变参数和最新持久阶段。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub ticket: Ticket,
    pub phase: Phase,
}

/// 进程内命令。调用层须用已认证端点确定 caller，换任只允许隔离控制器提交。
#[derive(Clone, Debug)]
pub enum Command {
    Register {
        caller: Role,
        request: String,
        base: ImageRef,
        candidate: [u8; 32],
        seconds: u64,
    },
    Activate {
        caller: Role,
        receipt: Receipt,
    },
    Confirm {
        caller: Role,
        request: String,
        version: u64,
    },
    /// 准备失败只能撤销登记，应用失败只能撤销 Pending。
    Cancel {
        caller: Role,
        request: String,
        version: u64,
        expected: Phase,
    },
    /// 在调用方已隔离旧主和新主后，用旧授权作 CAS。
    Handover {
        previous: Role,
        next: String,
    },
    /// 定时器串行推进时间，可在没有 CLI 连接时触发到期。
    Tick,
    Lookup {
        request: String,
    },
}

/// 独立核实的最后状态指纹，绑定任期、版本高水位、历史和时间预算。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint([u8; 32]);

/// 任期和基线总是当前值，指定请求的 record 也可能是历史终态。
#[derive(Debug)]
pub struct Decision {
    pub role: Role,
    pub confirmed: ImageRef,
    pub high_water: u64,
    pub record: Option<Record>,
    /// 仅在返回当前在途请求且时间可信时存在。
    pub remaining_ms: Option<u64>,
    pub checkpoint: Checkpoint,
}

/// 记录按版本连续追加。保留引导高水位才能在重开时发现缺失的历史。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    nodes: [String; 2],
    role: Role,
    initial: ImageRef,
    initial_high_water: u64,
    records: Vec<Record>,
    /// 仅最后一条记录可以在途，终态清空窗口。
    #[serde(deserialize_with = "Option::deserialize")]
    window: Option<Window>,
}

impl Ledger {
    fn high_water(&self) -> u64 {
        self.records
            .last()
            .map_or(self.initial_high_water, |r| r.ticket.candidate.version)
    }
    fn confirmed(&self) -> ImageRef {
        self.records
            .iter()
            .rev()
            .find(|r| r.phase == Phase::Confirmed)
            .map_or(self.initial, |r| r.ticket.candidate)
    }
    fn live(&self) -> Option<&Record> {
        self.records.last().filter(|r| r.phase.live())
    }
    fn checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint(super::digest(&serde_json::to_vec(self)?)))
    }
    fn find(&self, id: &str) -> Result<usize> {
        self.records
            .iter()
            .position(|r| r.ticket.request == id)
            .ok_or_else(|| Error::new(std::io::ErrorKind::NotFound, "unknown request"))
    }
    fn owner(&self, caller: &Role) -> Result<()> {
        if caller != &self.role || caller.owner.is_none() {
            return Err(Error::other("not the current owner and term"));
        }
        Ok(())
    }
    /// 复算基线、版本与在途关系。损坏或矛盾的快照不产生授权。
    fn validate(&self) -> Result<()> {
        let [a, b] = &self.nodes;
        if a.is_empty()
            || b.is_empty()
            || a == b
            || self.role.cluster.is_empty()
            || self
                .role
                .owner
                .as_ref()
                .is_some_and(|n| !self.nodes.contains(n))
            || (self.role.term == 0) != self.role.owner.is_none()
            || self.initial.version > self.initial_high_water
        {
            return Err(Error::other("invalid authority bootstrap or role"));
        }
        let mut base = self.initial;
        let mut version = self.initial_high_water;
        let mut term = 0;
        let mut ids = HashSet::new();
        for (index, r) in self.records.iter().enumerate() {
            let t = &r.ticket;
            let window_ms = duration_ms(t.seconds)?;
            let same_owner = (self.role.term % 2) == (t.origin.term % 2);
            if t.origin.cluster != self.role.cluster
                || t.origin.term == 0
                || t.origin.term < term
                || t.origin.term > self.role.term
                || t.origin
                    .owner
                    .as_ref()
                    .is_none_or(|n| !self.nodes.contains(n) || n == &t.standby)
                || !self.nodes.contains(&t.standby)
                || (t.origin.owner == self.role.owner) != same_owner
                || t.request.is_empty()
                || !ids.insert(&t.request)
                || t.base != base
                || version.checked_add(1) != Some(t.candidate.version)
                || t.deadline_ms < window_ms
                || (r.phase.live() && index + 1 != self.records.len())
                || (r.phase == Phase::Registered && t.origin != self.role)
            {
                return Err(Error::other("inconsistent authority history"));
            }
            if r.phase == Phase::Confirmed {
                base = t.candidate;
            }
            version = t.candidate.version;
            term = t.origin.term;
        }
        match (self.live(), &self.window) {
            (Some(r), Some(w)) if w.valid(&r.ticket) => Ok(()),
            (None, None) => Ok(()),
            _ => Err(Error::other("inconsistent authority deadline")),
        }
    }
}

fn duration_ms(seconds: u64) -> Result<u64> {
    seconds
        .checked_mul(1000)
        .filter(|v| *v > 0)
        .ok_or_else(|| Error::other("invalid confirmation window"))
}

/// 独占状态目录的写入者。替换后的持久性未知时禁止再发布任何结果。
pub struct Authority {
    store: Store,
    ledger: Ledger,
    checkpoint: Checkpoint,
    frozen: bool,
}

impl Authority {
    /// 显式创建无主集群。调用方传入双端已核实基线和最大已用编号。
    pub fn create(
        mut store: Store,
        cluster: String,
        nodes: [String; 2],
        initial: ImageRef,
        initial_high_water: u64,
    ) -> Result<Self> {
        let ledger = Ledger {
            nodes,
            role: Role {
                cluster,
                term: 0,
                owner: None,
            },
            initial,
            initial_high_water,
            records: Vec::new(),
            window: None,
        };
        ledger.validate()?;
        let checkpoint = ledger.checkpoint()?;
        store
            .create_ha(HaSnapshot::Authority, &ledger)
            .map_err(SaveError::into_io)?;
        Ok(Self {
            store,
            ledger,
            checkpoint,
            frozen: false,
        })
    }
    /// 离线检查只供核对现场。此指纹本身不能证明文件是最后有效副本。
    pub fn inspect(store: &Store) -> Result<Checkpoint> {
        let ledger: Ledger = store.read_ha(HaSnapshot::Authority)?;
        ledger.validate()?;
        ledger.checkpoint()
    }
    /// expected 必须来自独立可信的最后决定或人工核实，不可从待恢复文件自行推导。
    pub fn open(store: Store, expected: &Checkpoint) -> Result<Self> {
        let ledger: Ledger = store.read_ha(HaSnapshot::Authority)?;
        ledger.validate()?;
        let checkpoint = ledger.checkpoint()?;
        if &checkpoint != expected {
            return Err(Error::other(
                "authority checkpoint differs from recovery evidence",
            ));
        }
        store.sync_directory()?;
        Ok(Self {
            store,
            ledger,
            checkpoint,
            frozen: false,
        })
    }
    fn save(&mut self, next: Ledger) -> Result<()> {
        let checkpoint = next.checkpoint()?;
        if let Err(e) = self.store.save_ha(HaSnapshot::Authority, &next) {
            self.frozen = matches!(e, SaveError::After(_));
            return Err(e.into_io());
        }
        self.ledger = next;
        self.checkpoint = checkpoint;
        Ok(())
    }

    /// 单线程串行裁决。时间收紧或到期先独立落盘，即使紧随其后的命令被拒绝。
    pub fn decide(&mut self, command: Command, now: ClockSample) -> Result<Decision> {
        if self.frozen {
            return Err(Error::other(
                "authority durability unknown; reopen with verified evidence",
            ));
        }
        // 终态查询不依赖另一笔在途事务的时钟可信度。
        if let Command::Lookup { request } = &command {
            let index = self.ledger.find(request)?;
            if !self.ledger.records[index].phase.live() {
                return Ok(self.reply(Some(index), None));
            }
        }
        let mut remaining = None;
        if let Some(current) = &self.ledger.window {
            let deadline = self.ledger.records.last().unwrap().ticket.deadline_ms;
            let (window, left) = current.sample(deadline, &now)?;
            remaining = Some(left);
            if window != *current || left == 0 {
                let mut next = self.ledger.clone();
                if left == 0 {
                    next.records.last_mut().unwrap().phase = Phase::Expired;
                    next.window = None;
                    remaining = None;
                } else {
                    next.window = Some(window);
                }
                self.save(next)?;
            }
        }
        match command {
            Command::Tick => Ok(self.reply(self.live_index(), remaining)),
            Command::Lookup { request } => {
                Ok(self.reply(Some(self.ledger.find(&request)?), remaining))
            }
            Command::Handover { previous, next } => {
                if previous != self.ledger.role
                    || !self.ledger.nodes.contains(&next)
                    || previous.owner.as_ref() == Some(&next)
                {
                    return Err(Error::other("invalid handover or stale term"));
                }
                let mut state = self.ledger.clone();
                state.role.term = previous
                    .term
                    .checked_add(1)
                    .ok_or_else(|| Error::other("term exhausted"))?;
                state.role.owner = Some(next);
                let index = self.live_index();
                if let Some(i) = index
                    && state.records[i].phase == Phase::Registered
                {
                    state.records[i].phase = Phase::Cancelled;
                    state.window = None;
                }
                self.save(state)?;
                Ok(self.reply(index, remaining))
            }
            Command::Register {
                caller,
                request,
                base,
                candidate,
                seconds,
            } => {
                self.ledger.owner(&caller)?;
                if let Ok(i) = self.ledger.find(&request) {
                    let t = &self.ledger.records[i].ticket;
                    if t.origin != caller
                        || t.base != base
                        || t.candidate.digest != candidate
                        || t.seconds != seconds
                    {
                        return Err(Error::other("request parameters differ"));
                    }
                    return Ok(self.reply(Some(i), remaining));
                }
                if request.is_empty()
                    || base != self.ledger.confirmed()
                    || self.ledger.live().is_some()
                {
                    return Err(Error::other(
                        "invalid request, stale baseline or transaction in progress",
                    ));
                }
                let version = self
                    .ledger
                    .high_water()
                    .checked_add(1)
                    .ok_or_else(|| Error::other("version exhausted"))?;
                let ms = duration_ms(seconds)?;
                let (deadline_ms, window) = Window::start(&now, ms)?;
                let standby = self
                    .ledger
                    .nodes
                    .iter()
                    .find(|n| Some(*n) != caller.owner.as_ref())
                    .unwrap()
                    .clone();
                let ticket = Ticket {
                    origin: caller,
                    standby,
                    request,
                    base,
                    candidate: ImageRef {
                        version,
                        digest: candidate,
                    },
                    seconds,
                    deadline_ms,
                };
                let mut state = self.ledger.clone();
                state.records.push(Record {
                    ticket,
                    phase: Phase::Registered,
                });
                state.window = Some(window);
                self.save(state)?;
                Ok(self.reply(self.live_index(), Some(ms)))
            }
            Command::Activate { caller, receipt } => {
                self.ledger.owner(&caller)?;
                let t = &receipt.ticket;
                let i = self.ledger.find(&t.request)?;
                if t.origin != caller
                    || self.ledger.records[i].ticket != *t
                    || receipt.node != t.standby
                {
                    return Err(Error::other("invalid standby receipt"));
                }
                self.transition(i, Phase::Registered, Phase::Pending, remaining)
            }
            Command::Confirm {
                caller,
                request,
                version,
            } => {
                let i = self.target(&caller, &request, version)?;
                self.transition(i, Phase::Pending, Phase::Confirmed, remaining)
            }
            Command::Cancel {
                caller,
                request,
                version,
                expected,
            } => {
                let i = self.target(&caller, &request, version)?;
                if !expected.live() {
                    return Err(Error::other("invalid cancellation precondition"));
                }
                self.transition(i, expected, Phase::Cancelled, remaining)
            }
        }
    }
    fn live_index(&self) -> Option<usize> {
        self.ledger.live().map(|_| self.ledger.records.len() - 1)
    }
    fn target(&self, caller: &Role, id: &str, version: u64) -> Result<usize> {
        self.ledger.owner(caller)?;
        let i = self.ledger.find(id)?;
        if self.ledger.records[i].ticket.candidate.version != version {
            return Err(Error::other("request version mismatch"));
        }
        Ok(i)
    }
    /// 重试可读取同一决定。只有从预期前态出发才能改写当前在途事务。
    fn transition(
        &mut self,
        i: usize,
        expected: Phase,
        target: Phase,
        remaining: Option<u64>,
    ) -> Result<Decision> {
        let current = self.ledger.records[i].phase;
        if current != target {
            if current != expected {
                return Err(Error::other(format!(
                    "expected {expected:?}, found {current:?}"
                )));
            }
            let mut next = self.ledger.clone();
            next.records[i].phase = target;
            if !target.live() {
                next.window = None;
            }
            self.save(next)?;
        }
        Ok(self.reply(Some(i), remaining))
    }
    fn reply(&self, index: Option<usize>, remaining: Option<u64>) -> Decision {
        let record = index.map(|i| self.ledger.records[i].clone());
        Decision {
            role: self.ledger.role.clone(),
            confirmed: self.ledger.confirmed(),
            high_water: self.ledger.high_water(),
            remaining_ms: remaining.filter(|_| record.as_ref().is_some_and(|r| r.phase.live())),
            record,
            checkpoint: self.checkpoint,
        }
    }
}

#[cfg(test)]
mod tests;
