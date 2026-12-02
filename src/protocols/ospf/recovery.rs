//! FRR 逐操作执行日志。持久游标允许在守护进程已写入但回执尚未保存时从现场恢复。
#[cfg(test)]
mod tests {
    use super::*;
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
