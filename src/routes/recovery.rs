//! 持久化路由事务。磁盘与内核不能一起提交，逐键记录写入意图和成功回执。
use super::{Backend, Installed, Route, linux};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{Error, Result};

/// 只有相同网络上下文中的持久化记录能证明管理权。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Records {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wan: Option<crate::wan::recovery::Records>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bgp: Option<crate::protocols::bgp::recovery::Records>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<crate::protocols::ospf::recovery::Records>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addresses: Option<crate::interfaces::recovery::Records>,
    pub format: u8,
    pub context: linux::Context,
    /// 主机重启后尚未重装的已确认条目；只有目标空闲且网卡身份吻合时继续。
    pub restore_queue: Vec<Installed>,
    pub owned: Vec<Installed>,
    pub journal: Option<Journal>,
}
impl Records {
    /// 损坏的前后值或重复的键不能作为恢复时写内核的依据。
    pub fn validate(&self) -> Result<()> {
        fn valid_set(items: &[Installed]) -> Result<()> {
            let mut keys = std::collections::BTreeSet::new();
            for item in items {
                let mut route = item.route.clone();
                route.normalize()?;
                if route != item.route || item.ifindex == 0 || !keys.insert(item.route.key()) {
                    return Err(Error::other("invalid installed route in snapshot"));
                }
            }
            Ok(())
        }
        if let Some(w) = &self.wan {
            w.validate()?;
        }
        if let Some(p) = &self.bgp {
            p.validate()?;
        }
        if let Some(p) = &self.ospf {
            p.validate()?;
        }
        if let Some(a) = &self.addresses {
            a.validate()?;
        }
        valid_set(&self.owned)?;
        valid_set(&self.restore_queue)?;
        if let Some(j) = &self.journal {
            valid_set(&j.desired)?;
            let mut expected = std::collections::BTreeMap::new();
            for old in &self.owned {
                let new = j.desired.iter().find(|i| i.route.key() == old.route.key());
                if new != Some(old) {
                    expected.insert(old.route.key(), (Some(old), new));
                }
            }
            for new in &j.desired {
                if !self.owned.iter().any(|i| i.route.key() == new.route.key()) {
                    expected.insert(new.route.key(), (None, Some(new)));
                }
            }
            for change in &j.changes {
                let r = change
                    .before
                    .as_ref()
                    .or(change.after.as_ref())
                    .ok_or_else(|| Error::other("empty recovery step"))?;
                if expected.remove(&r.route.key())
                    != Some((change.before.as_ref(), change.after.as_ref()))
                {
                    return Err(Error::other("route journal differs from ownership records"));
                }
            }
            if !expected.is_empty() || !self.restore_queue.is_empty() {
                return Err(Error::other("incomplete route journal"));
            }
        }
        Ok(())
    }
}
/// changes 只记录不同的键，desired 同时包含原本无需修改的条目。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Journal {
    pub version: u64,
    pub phase: Phase,
    pub desired: Vec<Installed>,
    pub changes: Vec<Change>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Applying,
    Pending,
    RollingBack,
    Conflict,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub before: Option<Installed>,
    pub after: Option<Installed>,
    pub step: Step,
    pub conflict: Option<Value>,
}
/// Adding/Removing 表示尚无持久回执；Removed 是更新同键条目的中间空档。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Planned,
    Removing,
    Removed,
    Adding,
    Applied,
    UndoRemoving,
    UndoAdding,
    Restored,
}

impl Change {
    pub fn route(&self) -> &Route {
        &self
            .before
            .as_ref()
            .or(self.after.as_ref())
            .expect("validated change")
            .route
    }
}
/// 同键可以有外部路径；必须匹配全部可识别属性与原接口身份。
pub fn check(b: &impl Backend, r: &Route, expect: Option<&Installed>) -> Result<()> {
    let rows = b.entries(r)?;
    let ok = match expect {
        None => rows.is_empty(),
        Some(i) => {
            rows.len() == 1 && linux::matches(&rows[0], &i.route) && b.identify(&i.route)? == *i
        }
    };
    if !ok {
        return Err(Error::other(format!(
            "route conflict: main {} metric {} observed {}",
            r.destination,
            r.metric,
            Value::Array(rows)
        )));
    }
    Ok(())
}

/// 在任何内核写入前检查整份配置及全部已受管路径。
pub fn prepare(
    b: &impl Backend,
    version: u64,
    owned: &[Installed],
    routes: &[Route],
) -> Result<Journal> {
    for old in owned {
        check(b, &old.route, Some(old))?;
    }
    let mut desired = Vec::new();
    for r in routes {
        if !owned.iter().any(|i| i.route.key() == r.key()) {
            check(b, r, None)?
        }
        desired.push(b.identify(r)?)
    }
    let mut changes = Vec::new();
    for old in owned {
        let new = desired.iter().find(|i| i.route.key() == old.route.key());
        if new != Some(old) {
            changes.push(Change {
                before: Some(old.clone()),
                after: new.cloned(),
                step: Step::Planned,
                conflict: None,
            })
        }
    }
    for new in &desired {
        if !owned.iter().any(|o| o.route.key() == new.route.key()) {
            changes.push(Change {
                before: None,
                after: Some(new.clone()),
                step: Step::Planned,
                conflict: None,
            })
        }
    }
    Ok(Journal {
        version,
        phase: Phase::Applying,
        desired,
        changes,
    })
}

/// 分开返回内核失败和持久化失败。后者要求停止写入，由重启核对磁盘现场。
pub fn apply(
    b: &impl Backend,
    j: &mut Journal,
    mut save: impl FnMut(&Journal) -> Result<()>,
    mut expired: impl FnMut() -> bool,
) -> Result<Result<()>> {
    for idx in 0..j.changes.len() {
        let c = j.changes[idx].clone();
        if expired() {
            return Ok(Err(Error::other("confirmation deadline reached")));
        }
        // 接管或重启后只重做有证据的步骤。Adding 时发现同值条目仍不能证明是本机写入。
        if c.step == Step::Applied {
            if let Err(e) = check(b, c.route(), c.after.as_ref()) {
                return Ok(Err(e));
            }
            continue;
        }
        let vacant = matches!(c.step, Step::Removed | Step::Adding);
        if !vacant && !matches!(c.step, Step::Planned | Step::Removing) {
            return Ok(Err(Error::other("cannot apply a route being rolled back")));
        }
        if let Err(e) = check(b, c.route(), if vacant { None } else { c.before.as_ref() }) {
            return Ok(Err(e));
        }
        if let Some(old) = &c.before
            && !vacant
        {
            j.changes[idx].step = Step::Removing;
            save(j)?;
            if let Err(e) = b
                .change(old, false)
                .and_then(|()| check(b, c.route(), None))
            {
                return Ok(Err(e));
            }
            j.changes[idx].step = Step::Removed;
            save(j)?;
        }
        if let Some(new) = &c.after {
            if expired() {
                return Ok(Err(Error::other("confirmation deadline reached")));
            }
            j.changes[idx].step = Step::Adding;
            save(j)?;
            if let Err(e) = b
                .change(new, true)
                .and_then(|()| check(b, c.route(), Some(new)))
            {
                return Ok(Err(e));
            }
        }
        j.changes[idx].step = Step::Applied;
        save(j)?;
    }
    if expired() {
        return Ok(Err(Error::other("confirmation deadline reached")));
    }
    Ok(Ok(()))
}

/// 对每个键单独补偿。保存意图与回执之间的模糊窗口从严保留现场。
pub fn rollback(
    b: &impl Backend,
    j: &mut Journal,
    mut save: impl FnMut(&Journal) -> Result<()>,
) -> Result<bool> {
    j.phase = Phase::RollingBack;
    save(j)?;
    for idx in (0..j.changes.len()).rev() {
        let c = j.changes[idx].clone();
        if c.step == Step::Restored && check(b, c.route(), c.before.as_ref()).is_ok() {
            if c.conflict.is_some() {
                j.changes[idx].conflict = None;
                save(j)?;
            }
            continue;
        }
        let mut result = Ok(());
        if check(b, c.route(), c.before.as_ref()).is_err() {
            let mut vacant = matches!(c.step, Step::Removed | Step::UndoAdding | Step::Adding)
                || (c.step == Step::Applied && c.after.is_none());
            if let Some(after) = &c.after
                && matches!(c.step, Step::Applied | Step::UndoRemoving)
            {
                if check(b, c.route(), Some(after)).is_ok() {
                    j.changes[idx].step = Step::UndoRemoving;
                    save(j)?;
                    result = b
                        .change(after, false)
                        .and_then(|()| check(b, c.route(), None));
                    vacant = result.is_ok();
                    if vacant {
                        j.changes[idx].step = Step::Removed;
                        save(j)?;
                    }
                } else if c.step == Step::UndoRemoving && check(b, c.route(), None).is_ok() {
                    vacant = true
                }
            }
            if result.is_ok() {
                if vacant {
                    result = check(b, c.route(), None);
                    if let Some(old) = &c.before
                        && result.is_ok()
                    {
                        j.changes[idx].step = Step::UndoAdding;
                        save(j)?;
                        result = b
                            .change(old, true)
                            .and_then(|()| check(b, c.route(), Some(old)));
                    }
                } else {
                    result = Err(Error::other(
                        "ownership or kernel acknowledgement uncertain",
                    ));
                }
            }
        }
        match result {
            Ok(()) => {
                j.changes[idx].step = Step::Restored;
                j.changes[idx].conflict = None;
            }
            Err(e) => {
                let observed = b
                    .entries(c.route())
                    .map(Value::Array)
                    .unwrap_or_else(|e| json!({"read_error":e.to_string()}));
                j.changes[idx].conflict = Some(
                    json!({"table":254,"destination":c.route().destination,"metric":c.route().metric,"restore":c.before,"applied":c.after,"observed":observed,"reason":e.to_string()}),
                )
            }
        }
        save(j)?;
    }
    let clean = j
        .changes
        .iter()
        .all(|c| c.step == Step::Restored && c.conflict.is_none());
    if !clean {
        j.phase = Phase::Conflict;
        save(j)?
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// 测试后端只保存原始观察值，便于模拟与内核写入不同步的磁盘快照。
    #[derive(Default)]
    struct Kernel(RefCell<Vec<Value>>);
    impl Backend for Kernel {
        fn entries(&self, _: &Route) -> Result<Vec<Value>> {
            Ok(self.0.borrow().clone())
        }
        fn identify(&self, r: &Route) -> Result<Installed> {
            Ok(Installed {
                route: r.clone(),
                ifindex: 3,
                address: "00:00:00:00:00:01".into(),
                device: None,
            })
        }
        fn change(&self, i: &Installed, add: bool) -> Result<()> {
            if add {
                self.0.replace(vec![json!({"dst":i.route.destination,"dev":i.route.dev,"metric":i.route.metric,"scope":253,"protocol":4})]);
            } else {
                self.0.replace(vec![]);
            }
            Ok(())
        }
    }
    #[test]
    fn lost_progress_after_kernel_add_preserves_unproven_route() {
        let b = Kernel::default();
        let route = Route {
            destination: "192.0.2.0/24".into(),
            dev: "wan0".into(),
            via: None,
            metric: 10,
        };
        let mut j = prepare(&b, 1, &[], &[route]).unwrap();
        let mut disk = j.clone();
        assert!(
            apply(
                &b,
                &mut j,
                |next| {
                    if next.changes[0].step == Step::Applied {
                        return Err(Error::other("interrupted before progress save"));
                    }
                    disk = next.clone();
                    Ok(())
                },
                || false
            )
            .is_err()
        );
        assert_eq!(disk.changes[0].step, Step::Adding);
        // 同一个内核值只有持久回执能证实：已记账的 Applied 可只读续跑，Adding 不能认领。
        let no_write = |_: &Journal| -> Result<()> { panic!("unexpected route mutation") };
        apply(&b, &mut j, no_write, || false).unwrap().unwrap();
        assert!(apply(&b, &mut disk, no_write, || false).unwrap().is_err());
        assert!(!rollback(&b, &mut disk, |_| Ok(())).unwrap());
        assert_eq!(b.0.borrow().len(), 1);
        b.0.borrow_mut().clear();
        assert!(rollback(&b, &mut disk, |_| Ok(())).unwrap());
        assert!(rollback(&b, &mut disk, |_| Ok(())).unwrap());
    }
    #[test]
    fn interruption_at_each_snapshot_boundary_converges_or_reports_conflict() {
        // 对同键更换接口，枚举每一个实际保存点，分别模拟替换快照前后中断。
        for undo in [false, true] {
            for written in [false, true] {
                for stop in 1.. {
                    let b = Kernel::default();
                    let old = Route {
                        destination: "192.0.2.0/24".into(),
                        dev: "wan0".into(),
                        via: None,
                        metric: 10,
                    };
                    let new = Route {
                        dev: "wan1".into(),
                        ..old.clone()
                    };
                    let installed = b.identify(&old).unwrap();
                    b.change(&installed, true).unwrap();
                    let mut j = prepare(&b, 2, std::slice::from_ref(&installed), &[new]).unwrap();
                    if undo {
                        apply(&b, &mut j, |_| Ok(()), || false).unwrap().unwrap();
                    }
                    let mut disk = j.clone();
                    let mut calls = 0;
                    let interrupt = |next: &Journal| {
                        calls += 1;
                        if calls != stop || written {
                            disk = next.clone()
                        }
                        if calls == stop {
                            Err(Error::other("simulated interruption"))
                        } else {
                            Ok(())
                        }
                    };
                    let interrupted = if undo {
                        rollback(&b, &mut j, interrupt).is_err()
                    } else {
                        apply(&b, &mut j, interrupt, || false).is_err()
                    };
                    if !interrupted {
                        break;
                    }
                    let mut restarted: Journal =
                        serde_json::from_slice(&serde_json::to_vec(&disk).unwrap()).unwrap();
                    if !rollback(&b, &mut restarted, |_| Ok(())).unwrap() {
                        assert_eq!(restarted.phase, Phase::Conflict);
                        assert!(restarted.changes[0].conflict.is_some());
                        b.change(&installed, true).unwrap(); // 管理员核对并恢复旧值。
                    }
                    assert!(rollback(&b, &mut restarted, |_| Ok(())).unwrap());
                    check(&b, &old, Some(&installed)).unwrap();
                }
            }
        }
    }
}
