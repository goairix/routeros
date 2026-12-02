//! FRR 逐操作执行日志。持久游标允许在守护进程已写入但回执尚未保存时从现场恢复。
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ospf_recovery_rejects_corrupt_interface_receipt() {
        let p: Records = serde_json::from_value(serde_json::json!({
            "binding":{"dir":"/run/frr","device":1,"inode":1},
            "owned":{"ospf":{"router_id":"192.0.2.1","interfaces":[{"dev":"bad interface","area":"0.0.0.0"}]}},
            "journal":null
        })).unwrap();
        assert!(p.validate().is_err());
    }
    #[test]
    fn ospf_recovery_rejects_invalid_cursor() {
        let p = Progress {
            cursor: 1,
            writing: None,
            error: None,
        };
        assert!(p.validate(0).is_err());
    }
}

use super::{
    Family, Instance,
    frr::{Binding, Fact, Running},
};
use crate::interfaces::address::Address;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Error, Result},
};

/// 当前节点分别管理的两个协议实例，不包含任何动态学习的路由。
pub type Instances = BTreeMap<Family, Instance>;

/// 现场适配器只操作具备可比较前置状态的一个配置对象。
pub trait Backend {
    fn read(&self, family: Family) -> Result<Running>;
    fn change(&self, family: Family, before: &Running, fact: &Fact, add: bool) -> Result<()>;
}
impl Backend for Binding {
    fn read(&self, f: Family) -> Result<Running> {
        self.read_running(f)
    }
    fn change(&self, f: Family, b: &Running, x: &Fact, add: bool) -> Result<()> {
        Binding::change(self, f, b, x, add)
    }
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    /// 已回读且保存的操作数；操作序列可由旧实例和目标实例唯一重建。
    cursor: usize,
    /// 发出命令前持久保存下一游标，回执丢失时只接受这两个可解释的现场状态。
    writing: Option<usize>,
    error: Option<String>,
}
impl Progress {
    fn validate(&self, count: usize) -> Result<()> {
        if self.cursor > count
            || self
                .writing
                .is_some_and(|w| w > count || w.abs_diff(self.cursor) != 1)
        {
            return Err(Error::other("invalid OSPF journal cursor"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub version: u64,
    pub desired: Instances,
    progress: BTreeMap<Family, Progress>,
}
/// 管理归属绑定到本节点显式指定的 FRR 实例目录。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Records {
    pub binding: Binding,
    pub owned: Instances,
    #[serde(default)]
    generations: BTreeMap<Family, String>,
    /// 守护进程换代后的独立恢复记录，仅从空实例重建有管理权的配置。
    #[serde(default)]
    replay: Option<(Family, String, Journal)>,
    pub journal: Option<Journal>,
}
fn advance(r: &mut Running, (fact, add): &(Fact, bool)) {
    if *add {
        r.facts.insert(fact.clone());
    } else {
        r.facts.remove(fact);
    }
}
fn families(base: &Instances, goal: &Instances) -> BTreeSet<Family> {
    base.keys().chain(goal.keys()).copied().collect()
}
impl Journal {
    /// 一次性预检所有参与的协议。任何外部占用都在首个命令发出之前拒绝。
    pub fn prepare(
        backend: &impl Backend,
        version: u64,
        base: &Instances,
        goal: Instances,
    ) -> Result<Self> {
        let mut progress = BTreeMap::new();
        for f in families(base, &goal) {
            if backend.read(f)? != Running::target(base.get(&f)) {
                return Err(Error::other(format!(
                    "{} has external running configuration",
                    f.daemon()
                )));
            }
            progress.insert(f, Progress::default());
        }
        Ok(Self {
            version,
            desired: goal,
            progress,
        })
    }
    pub fn verify(&self, backend: &impl Backend, base: &Instances) -> Result<()> {
        for f in families(base, &self.desired) {
            if backend.read(f)? != Running::target(self.desired.get(&f)) {
                return Err(Error::other(format!("{} readback differs", f.daemon())));
            }
        }
        Ok(())
    }
    /// 外层错误表示日志无法持久化，立即停止。协议错误记录到日志，回滚时继续处理其余协议。
    pub fn run(
        &mut self,
        backend: &impl Backend,
        base: &Instances,
        undo: bool,
        mut save: impl FnMut(&Self) -> Result<()>,
        mut permit: impl FnMut() -> Result<()>,
    ) -> Result<Result<()>> {
        let mut all = families(base, &self.desired)
            .into_iter()
            .collect::<Vec<_>>();
        if all.iter().copied().ne(self.progress.keys().copied()) {
            return Err(Error::other("incomplete OSPF journal"));
        }
        if undo {
            all.reverse();
        }
        let mut failure = None;
        for f in all {
            let start = Running::target(base.get(&f));
            let changes = start.delta(&Running::target(self.desired.get(&f)));
            let goal = if undo { 0 } else { changes.len() };
            self.progress[&f].validate(changes.len())?;
            loop {
                let p = &self.progress[&f];
                let cursor = p.cursor;
                if undo && cursor == 0 && p.writing.is_none() {
                    break;
                }
                let mut expected = start.clone();
                for op in &changes[..cursor] {
                    advance(&mut expected, op);
                }
                let observed = (|| -> Result<Option<usize>> {
                    permit()?;
                    let actual = backend.read(f)?;
                    if actual == expected {
                        return Ok(None);
                    }
                    if let Some(next) = p.writing {
                        let (fact, add) = &changes[cursor.min(next)];
                        advance(
                            &mut expected,
                            &(fact.clone(), if next > cursor { *add } else { !*add }),
                        );
                        if actual == expected {
                            return Ok(Some(next));
                        }
                    }
                    Err(Error::other(format!(
                        "{} external change near step {cursor}: expected {:?}, observed {:?}",
                        f.daemon(),
                        expected.facts,
                        actual.facts
                    )))
                })();
                let outcome = match observed {
                    Ok(applied) if applied.is_some() || p.writing.is_some() => {
                        let p = self.progress.get_mut(&f).unwrap();
                        p.cursor = applied.unwrap_or(cursor);
                        p.writing = None;
                        p.error = None;
                        save(self)?;
                        continue;
                    }
                    Ok(_) if goal == cursor => {
                        if p.error.is_some() {
                            self.progress.get_mut(&f).unwrap().error = None;
                            save(self)?;
                        }
                        break;
                    }
                    Ok(_) => {
                        let next = if undo { cursor - 1 } else { cursor + 1 };
                        self.progress.get_mut(&f).unwrap().writing = Some(next);
                        save(self)?;
                        let (fact, add) = &changes[cursor.min(next)];
                        let command = permit().and_then(|()| {
                            backend.change(f, &expected, fact, if undo { !*add } else { *add })
                        });
                        // 即使命令成功退出，也必须取得下一状态的回读，避免无限重复已被忽略的命令。
                        command.and_then(|()| {
                            advance(
                                &mut expected,
                                &(fact.clone(), if undo { !*add } else { *add }),
                            );
                            if backend.read(f)? != expected {
                                return Err(Error::other(format!(
                                    "{} change was not applied: {fact:?}",
                                    f.daemon()
                                )));
                            }
                            Ok(())
                        })
                    }
                    Err(e) => Err(e),
                };
                if let Err(e) = outcome {
                    self.progress.get_mut(&f).unwrap().error = Some(e.to_string());
                    save(self)?;
                    if !undo {
                        return Ok(Err(e));
                    }
                    failure = Some(e);
                    break;
                }
                let p = self.progress.get_mut(&f).unwrap();
                p.cursor = p.writing.take().unwrap();
                p.error = None;
                save(self)?;
            }
        }
        Ok(failure.map_or(Ok(()), Err))
    }
}

#[cfg(test)]
mod recovery_cases {
    use super::*;
    use std::cell::RefCell;
    #[derive(Default)]
    struct Engine(RefCell<BTreeMap<Family, Running>>);
    impl Backend for Engine {
        fn read(&self, f: Family) -> Result<Running> {
            Ok(self.0.borrow().get(&f).cloned().unwrap_or_default())
        }
        fn change(&self, f: Family, b: &Running, x: &Fact, add: bool) -> Result<()> {
            let mut all = self.0.borrow_mut();
            let r = all.entry(f).or_default();
            assert_eq!(r, b);
            advance(r, &(x.clone(), add));
            Ok(())
        }
    }
    #[test]
    fn ospf_recovery_after_lost_receipt_and_external_edit() {
        let e = Engine::default();
        let empty = Instances::new();
        let i = Instance {
            router_id: "192.0.2.1".parse().unwrap(),
            interfaces: vec![],
        };
        let goal = Instances::from([(Family::V2, i.clone()), (Family::V3, i)]);
        let mut j = Journal::prepare(&e, 1, &empty, goal).unwrap();
        let mut saved = j.clone();
        assert!(
            j.run(
                &e,
                &empty,
                false,
                |p| {
                    if p.progress[&Family::V2].cursor == 1 {
                        return Err(Error::other("interrupted persist"));
                    }
                    saved = p.clone();
                    Ok(())
                },
                || Ok(())
            )
            .is_err()
        );
        let mut j: Journal = serde_json::from_slice(&serde_json::to_vec(&saved).unwrap()).unwrap();
        j.run(&e, &empty, false, |_| Ok(()), || Ok(()))
            .unwrap()
            .unwrap();
        j.verify(&e, &empty).unwrap();
        e.0.borrow_mut()
            .get_mut(&Family::V3)
            .unwrap()
            .facts
            .insert(Fact::Area("foreign".into()));
        assert!(
            j.run(&e, &empty, true, |_| Ok(()), || Ok(()))
                .unwrap()
                .is_err()
        );
        assert_eq!(e.read(Family::V2).unwrap(), Running::default());
        assert!(
            e.read(Family::V3)
                .unwrap()
                .facts
                .contains(&Fact::Area("foreign".into()))
        );
        e.0.borrow_mut()
            .get_mut(&Family::V3)
            .unwrap()
            .facts
            .remove(&Fact::Area("foreign".into()));
        for _ in 0..2 {
            j.run(&e, &empty, true, |_| Ok(()), || Ok(()))
                .unwrap()
                .unwrap();
        }
        assert_eq!(e.read(Family::V3).unwrap(), Running::default());
    }
}

impl Records {
    /// 磁盘记录须能重建合法的逐步操作序列；损坏的目标或游标不能授权写入 FRR。
    pub(crate) fn validate(&self) -> Result<()> {
        fn instances(items: &Instances) -> Result<()> {
            for instance in items.values() {
                let mut sorted = instance.clone();
                sorted.normalize()?;
                if sorted != *instance {
                    return Err(Error::other("non-canonical OSPF receipt"));
                }
            }
            Ok(())
        }
        fn journal(j: &Journal, base: &Instances) -> Result<()> {
            instances(&j.desired)?;
            let all = families(base, &j.desired);
            if all.iter().ne(j.progress.keys()) {
                return Err(Error::other("invalid OSPF journal families"));
            }
            for (&family, progress) in &j.progress {
                let count = Running::target(base.get(&family))
                    .delta(&Running::target(j.desired.get(&family)))
                    .len();
                progress.validate(count)?;
            }
            Ok(())
        }
        instances(&self.owned)?;
        if let Some(j) = &self.journal {
            journal(j, &self.owned)?;
        }
        if let Some((family, stamp, j)) = &self.replay {
            if stamp.is_empty() || j.desired.len() != 1 || !j.desired.contains_key(family) {
                return Err(Error::other("invalid OSPF replay"));
            }
            journal(j, &Instances::new())?;
        }
        Ok(())
    }
    /// 部署必须显式绑定绝对路径，管理操作始终验证原目录身份。
    pub fn bound(existing: Option<&Self>) -> Result<Self> {
        let path = std::env::var_os("ROUTEROS_FRR_DIR")
            .ok_or_else(|| Error::other("OSPF backend not bound: set ROUTEROS_FRR_DIR"))?;
        let binding = Binding::open(std::path::Path::new(&path))
            .map_err(|e| Error::other(format!("OSPF binding: {e}")))?;
        if let Some(r) = existing {
            if r.binding != binding {
                return Err(Error::other("OSPF management binding changed"));
            }
            return Ok(r.clone());
        }
        Ok(Self {
            binding,
            owned: Instances::new(),
            generations: Default::default(),
            replay: None,
            journal: None,
        })
    }
    /// 核对待确认或已确认的配置，邻接状态变化不改变配置确认结果。
    pub fn replaying(&self) -> bool {
        self.replay.is_some()
    }
    pub fn verify(&self) -> Result<()> {
        for f in families(
            &self.owned,
            self.journal.as_ref().map_or(&self.owned, |j| &j.desired),
        ) {
            if self.generations.get(&f) != Some(&self.binding.generation(f)?) {
                return Err(Error::other(format!("{} generation changed", f.daemon())));
            }
        }
        ready(
            self.journal
                .as_ref()
                .map(|j| &j.desired)
                .unwrap_or(&self.owned),
        )?;
        if let Some(j) = &self.journal {
            return j.verify(&self.binding, &self.owned);
        }
        for (&f, i) in &self.owned {
            if self.binding.read_running(f)? != Running::target(Some(i)) {
                return Err(Error::other(format!(
                    "{} confirmed configuration differs",
                    f.daemon()
                )));
            }
        }
        Ok(())
    }
    pub fn confirm(&mut self) {
        if let Some(j) = self.journal.take() {
            self.owned = j.desired;
        }
    }
}

/// 在实际启用前从同一网络命名空间回读接口地址。被动 IPv6 接口也须具有可通告的前缀。
pub fn ready(want: &Instances) -> Result<()> {
    ready_after(want, &[], &[])
}
/// 联合预检使用候选地址及现场未受管地址；实际执行时再次观察内核，包含 DAD 结果。
pub fn ready_after(want: &Instances, new: &[Address], old: &[Address]) -> Result<()> {
    if want.values().all(|i| i.interfaces.is_empty()) {
        return Ok(());
    }
    let links = crate::interfaces::show(None)?;
    for (&family, instance) in want {
        for i in &instance.interfaces {
            let rows = links
                .iter()
                .find(|l| l["ifname"] == i.dev)
                .and_then(|l| l["addr_info"].as_array())
                .ok_or_else(|| Error::other(format!("missing OSPF interface {}", i.dev)))?;
            let usable = new.iter().any(|a| {
                a.dev == i.dev
                    && match (family, a.cidr.ip) {
                        (Family::V2, std::net::IpAddr::V4(_)) => true,
                        (Family::V3, std::net::IpAddr::V6(ip)) => {
                            i.passive || ip.is_unicast_link_local()
                        }
                        _ => false,
                    }
            }) || rows.iter().any(|r| {
                if old.iter().any(|a| {
                    a.dev == i.dev
                        && !new.contains(a)
                        && r["local"]
                            .as_str()
                            .is_some_and(|s| s.parse::<std::net::IpAddr>().ok() == Some(a.cidr.ip))
                }) {
                    return false;
                }
                if r["tentative"] == true || r["dadfailed"] == true {
                    return false;
                }
                match family {
                    Family::V2 => r["family"] == "inet",
                    Family::V3 => r["family"] == "inet6" && (i.passive || r["scope"] == "link"),
                }
            });
            if !usable {
                return Err(Error::other(format!(
                    "{} interface {} lacks usable address",
                    family.daemon(),
                    i.dev
                )));
            }
        }
    }
    Ok(())
}

impl Records {
    /// 候选预检一并记下进程身份；同一个守护进程内的外部删除不会触发自动重建。
    pub fn prepare(&mut self, version: u64, want: Instances) -> Result<()> {
        if self.replay.is_some() {
            return Err(Error::other("OSPF daemon recovery incomplete"));
        }
        for f in families(&self.owned, &want) {
            let stamp = self.binding.generation(f)?;
            if self.generations.get(&f).is_some_and(|s| *s != stamp) {
                return Err(Error::other("OSPF daemon restarted; reconcile required"));
            }
            self.generations.insert(f, stamp);
        }
        self.journal = Some(Journal::prepare(&self.binding, version, &self.owned, want)?);
        Ok(())
    }
    /// 仅在换代证据和空现场同时成立时重新安装。每条重放命令仍沿用普通写入日志。
    pub fn refresh(
        &mut self,
        pending: bool,
        version: u64,
        mut save: impl FnMut(&Self) -> Result<()>,
        mut permit: impl FnMut() -> Result<()>,
    ) -> Result<Result<()>> {
        let desired = if pending {
            self.journal
                .as_ref()
                .map(|j| &j.desired)
                .unwrap_or(&self.owned)
        } else {
            &self.owned
        };
        let desired = desired.clone();
        let all = families(
            &self.owned,
            self.journal
                .as_ref()
                .map(|j| &j.desired)
                .unwrap_or(&desired),
        );
        for f in all {
            let stamp = match self.binding.generation(f) {
                Ok(s) => s,
                Err(e) => return Ok(Err(e)),
            };
            if self.generations.get(&f) == Some(&stamp)
                && self
                    .replay
                    .as_ref()
                    .is_none_or(|(family, _, _)| *family != f)
            {
                continue;
            }
            let want = desired
                .get(&f)
                .cloned()
                .map(|i| Instances::from([(f, i)]))
                .unwrap_or_default();
            let actual = match self.binding.read_running(f) {
                Ok(s) => s,
                Err(e) => return Ok(Err(e)),
            };
            if self
                .replay
                .as_ref()
                .is_some_and(|(family, _, _)| *family != f)
            {
                continue;
            }
            let mut j = match self.replay.as_ref() {
                Some((_, old, j)) if *old == stamp => j.clone(),
                _ if actual == Running::target(want.get(&f)) => {
                    self.generations.insert(f, stamp);
                    self.replay = None;
                    self.align(f, pending);
                    save(self)?;
                    continue;
                }
                _ if actual.facts.is_empty() && !want.is_empty() => {
                    match Journal::prepare(&self.binding, version, &Instances::new(), want.clone())
                    {
                        Ok(j) => j,
                        Err(e) => return Ok(Err(e)),
                    }
                }
                _ => {
                    return Ok(Err(Error::other(format!(
                        "{} restarted with external configuration",
                        f.daemon()
                    ))));
                }
            };
            let binding = self.binding.clone();
            self.replay = Some((f, stamp.clone(), j.clone()));
            save(self)?;
            let reverting = j.desired != want;
            let result = j.run(
                &binding,
                &Instances::new(),
                reverting,
                |progress| {
                    self.replay = Some((f, stamp.clone(), progress.clone()));
                    save(self)
                },
                &mut permit,
            )?;
            if result.is_err() {
                return Ok(result);
            }
            self.replay = None;
            if reverting {
                save(self)?;
                return Ok(Err(Error::other("OSPF replay rolled back; retry recovery")));
            }
            self.generations.insert(f, stamp);
            self.align(f, pending);
            save(self)?;
        }
        Ok(Ok(()))
    }
    fn align(&mut self, f: Family, pending: bool) {
        if let Some(j) = &mut self.journal
            && let Some(p) = j.progress.get_mut(&f)
        {
            p.cursor = if pending {
                Running::target(self.owned.get(&f))
                    .delta(&Running::target(j.desired.get(&f)))
                    .len()
            } else {
                0
            };
            p.writing = None;
            p.error = None;
        }
    }
}
