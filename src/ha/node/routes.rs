//! 在节点绑定的网络空间内执行路由事务。复制正文只含逻辑条目，本机日志才证明内核管理权。
use crate::routes::{
    Backend, Installed, Route,
    linux::{self, Linux},
    recovery::{self, Phase, Records, Step},
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    io::{Error, Result},
};

/// 对恢复模块的每次内核写入重新核实授权，读取现场本身不改变路由。
struct Checked<F>(RefCell<F>);
impl<F: FnMut() -> Result<()>> Backend for Checked<F> {
    fn identify(&self, r: &Route) -> Result<Installed> {
        Linux.identify(r)
    }
    fn entries(&self, r: &Route) -> Result<Vec<Value>> {
        Linux.entries(r)
    }
    fn change(&self, i: &Installed, add: bool) -> Result<()> {
        Linux.change_checked(i, add, &mut *self.0.borrow_mut())
    }
}
fn context(r: &Records) -> Result<()> {
    if r.format != 1 || r.context != linux::context()? || !r.restore_queue.is_empty() {
        return Err(Error::other(
            "HA route ownership context differs from this router",
        ));
    }
    r.validate()
}
fn same_set(owned: &[Installed], want: &[Route]) -> bool {
    owned.len() == want.len() && want.iter().all(|r| owned.iter().any(|i| i.route == *r))
}
/// 对外报告完整应用前，核对无需修改的条目、更新后的条目及应为空的删除键。
pub(super) fn verify(r: &Records, version: u64, want: &[Route]) -> Result<()> {
    context(r)?;
    let installed = match &r.journal {
        Some(j) if j.version == version && j.phase == Phase::Pending => {
            for c in &j.changes {
                if c.step != Step::Applied {
                    return Err(Error::other("incomplete route change"));
                }
                if c.after.is_none() {
                    recovery::check(&Linux, c.route(), None)?;
                }
            }
            &j.desired
        }
        Some(_) => return Err(Error::other("local route transaction incomplete")),
        None => &r.owned,
    };
    if !same_set(installed, want) {
        return Err(Error::other("installed route intent differs from target"));
    }
    for i in installed {
        recovery::check(&Linux, &i.route, Some(i))?;
    }
    Ok(())
}
/// 备机完成基线追平后才能暂存；主机也用同一整批预检，不写入内核。
pub(super) fn preflight(r: &Records, base: &[Route], want: &[Route]) -> Result<()> {
    context(r)?;
    if r.journal.is_some() || !same_set(&r.owned, base) {
        return Err(Error::other("local route baseline has not converged"));
    }
    recovery::prepare(&Linux, 0, &r.owned, want)?;
    Ok(())
}
/// 沿仲裁选定的版本推进。候选时期保留 before/after 到终态，已确认的同版只回读并转正。
pub(super) fn converge(
    r: &mut Records,
    version: u64,
    want: &[Route],
    pending: bool,
    mut save: impl FnMut(&Records) -> Result<()>,
    mut permit: impl FnMut() -> Result<()>,
) -> Result<()> {
    context(r)?;
    permit()?;
    let backend = Checked(RefCell::new(permit));
    if let Some(mut j) = r.journal.clone()
        && j.version != version
    {
        let clean = recovery::rollback(&backend, &mut j, |progress| {
            r.journal = Some(progress.clone());
            save(r)
        })?;
        if !clean {
            return Err(Error::other("route rollback has unresolved conflicts"));
        }
        r.journal = None;
        save(r)?;
    }
    let mut j = if let Some(j) = &r.journal {
        if !same_set(&j.desired, want) {
            return Err(Error::other(
                "route journal target differs from immutable image",
            ));
        }
        j.clone()
    } else {
        let j = recovery::prepare(&backend, version, &r.owned, want)?;
        if j.changes.is_empty() {
            return Ok(());
        }
        r.journal = Some(j.clone());
        save(r)?;
        j
    };
    if j.phase == Phase::Applying {
        recovery::apply(
            &backend,
            &mut j,
            |progress| {
                r.journal = Some(progress.clone());
                save(r)
            },
            || false,
        )??;
        j.phase = Phase::Pending;
        r.journal = Some(j.clone());
        save(r)?;
    }
    verify(r, version, want)?;
    if !pending {
        (backend.0.borrow_mut())()?;
        r.owned = j.desired;
        r.journal = None;
        save(r)?;
    }
    Ok(())
}
/// 部分应用时列出未完成的键。回滚保留当时的观察值，其他阶段只读取本机现场。
pub(super) fn issues(r: &Records, want: &[Route]) -> Vec<Value> {
    if let Err(e) = context(r) {
        return vec![json!({"reason":e.to_string()})];
    }
    let mut issues = Vec::new();
    let mut report = |route: &Route, reason: String| {
        issues.push(json!({"table":254,"destination":route.destination,"metric":route.metric,"reason":reason}));
    };
    let changes = r.journal.as_ref().map_or(&[][..], |j| j.changes.as_slice());
    for i in &r.owned {
        if !changes.iter().any(|c| c.route().key() == i.route.key())
            && let Err(e) = recovery::check(&Linux, &i.route, Some(i))
        {
            report(&i.route, e.to_string());
        }
    }
    if r.journal.is_none() {
        for route in want {
            if !r.owned.iter().any(|i| i.route.key() == route.key())
                && let Err(e) =
                    recovery::check(&Linux, route, None).and_then(|_| Linux.identify(route))
            {
                report(route, e.to_string());
            }
        }
    }
    for c in changes {
        if c.conflict.is_some() {
            continue;
        }
        let error = match c.step {
            Step::Applied => recovery::check(&Linux, c.route(), c.after.as_ref()).err(),
            Step::Restored => recovery::check(&Linux, c.route(), c.before.as_ref()).err(),
            other => Some(Error::other(format!(
                "route operation incomplete: {other:?}"
            ))),
        };
        if let Some(e) = error {
            report(c.route(), e.to_string());
        }
    }
    issues.extend(changes.iter().filter_map(|c| c.conflict.clone()));
    issues
}

/// 只标记已取得写入回执的条目。没有回执的中间步骤保留为未证实归属。
pub(super) fn inventory(r: &Records) -> Result<Vec<Value>> {
    context(r)?;
    let mut items = r.owned.clone();
    if let Some(j) = &r.journal {
        for c in &j.changes {
            if !matches!(c.step, Step::Planned | Step::Restored) {
                items.retain(|i| i.route.key() != c.route().key());
                if c.step == Step::Applied
                    && let Some(i) = &c.after
                {
                    items.push(i.clone());
                }
            }
        }
    }
    linux::show(&items)
}
