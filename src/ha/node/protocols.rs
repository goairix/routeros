//! 将仲裁选定的节点协议目标应用到本机 FRR，写入前验证任期，每一步的回执与节点日志一起保存。
use super::{ConfigImage, err};
use crate::{
    protocols::ospf::recovery::{self, Instances},
    routes::recovery::Records,
};
use std::io::Result;

/// 实际协议实例、所属版本和运行配置都一致时才允许打开转发门禁。
pub(super) fn verify(r: &Records, version: u64, want: &Instances) -> Result<()> {
    let Some(p) = &r.ospf else {
        return if want.is_empty() {
            Ok(())
        } else {
            Err(err("missing OSPF receipts"))
        };
    };
    let current = match &p.journal {
        Some(j) if j.version == version => &j.desired,
        Some(_) => return Err(err("OSPF transaction version differs")),
        None => &p.owned,
    };
    if current != want || p.replaying() {
        return Err(err("local OSPF target differs"));
    }
    recovery::Records::bound(Some(p))?;
    p.verify()
}

/// 只有本机已追平基线且两个协议的现场均可解释时才允许出具回执。
pub(super) fn preflight(
    r: &Records,
    base: &ConfigImage,
    candidate: &ConfigImage,
    node: &str,
) -> Result<()> {
    if candidate.local_bgp(node).is_some() || base.local_bgp(node).is_some() {
        return Err(err("HA eBGP session gate required"));
    }
    let want = candidate.local_protocols(node);
    if r.ospf.is_none() && want.is_empty() && base.local_protocols(node).is_empty() {
        return Ok(());
    }
    let mut p = recovery::Records::bound(r.ospf.as_ref())?;
    if p.owned != base.local_protocols(node) || p.journal.is_some() {
        return Err(err("OSPF baseline has not converged"));
    }
    recovery::ready_after(
        &want,
        &candidate.local_addresses(node, false),
        &base.local_addresses(node, false),
    )?;
    p.prepare(0, want)
}

/// 新目标使用已持久化的游标续写；退回旧目标时只撤销能由本机回执证明的现场。
pub(super) fn converge(
    r: &mut Records,
    version: u64,
    want: &Instances,
    pending: bool,
    mut save: impl FnMut(&Records) -> Result<()>,
    mut permit: impl FnMut() -> Result<()>,
) -> Result<()> {
    if r.ospf.is_none() && want.is_empty() {
        return Ok(());
    }
    let mut p = recovery::Records::bound(r.ospf.as_ref())?;
    let same = p.journal.as_ref().is_some_and(|j| j.version == version);
    if same && p.journal.as_ref().is_some_and(|j| &j.desired != want) {
        return Err(err("immutable OSPF target differs"));
    }
    let mut persist = |p: &recovery::Records| {
        r.ospf = Some(p.clone());
        save(r)
    };
    let refresh = p.refresh(same, version, &mut persist, &mut permit)?;
    if let Some(mut j) = p.journal.clone()
        && !same
    {
        // 只要现场足以证明可以撤销，另一个未写协议离线也不应阻止补偿。
        j.run(
            &p.binding.clone(),
            &p.owned.clone(),
            true,
            |progress| {
                p.journal = Some(progress.clone());
                persist(&p)
            },
            &mut permit,
        )??;
        if p.replaying() {
            refresh?;
            return Err(err("OSPF restart recovery incomplete"));
        }
        p.journal = None;
        persist(&p)?;
    } else {
        refresh?;
    }
    recovery::ready(want)?;
    if p.journal.is_none() && p.owned != *want {
        permit()?;
        p.prepare(version, want.clone())?;
        persist(&p)?;
    }
    if let Some(mut j) = p.journal.clone() {
        j.run(
            &p.binding.clone(),
            &p.owned.clone(),
            false,
            |progress| {
                p.journal = Some(progress.clone());
                persist(&p)
            },
            &mut permit,
        )??;
        p.verify()?;
        if !pending {
            permit()?;
            p.confirm();
            persist(&p)?;
        }
    } else {
        p.verify()?;
    }
    if p.owned.is_empty() && p.journal.is_none() {
        r.ospf = None;
        save(r)?;
    }
    Ok(())
}
