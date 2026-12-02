//! 单机协议事务与共享快照的衔接。协议变更必须在地址就绪后执行，在移除依赖地址之前恢复。
use super::{Manager, Records, SaveError};
use crate::{
    protocols::ospf::{self, Nodes, recovery},
    transaction::Config,
};
use std::io::Result;

pub(super) fn prepare(
    r: &mut Records,
    config: &mut Config,
    version: u64,
    explicit: bool,
    addresses: &[crate::interfaces::address::Address],
) -> Result<()> {
    if !explicit && r.ospf.is_none() {
        return Ok(());
    }
    let mut p = recovery::Records::bound(r.ospf.as_ref())?;
    let base = Nodes::from([("local".to_string(), p.owned.clone())]);
    let mut nodes = if explicit {
        ospf::desired(config, &base, &["local"])?
    } else {
        base
    };
    let want = nodes.remove("local").unwrap_or_default();
    let previous = r
        .addresses
        .iter()
        .flat_map(|a| a.owned.iter().map(|i| i.address.clone()))
        .collect::<Vec<_>>();
    recovery::ready_after(&want, addresses, &previous)?;
    p.prepare(version, want.clone())?;
    let normalized = serde_json::json!({"format":1,"nodes":{"local":want}});
    config.insert(
        "protocols".into(),
        serde_json::value::to_raw_value(&normalized)?,
    );
    r.ospf = Some(p);
    Ok(())
}
pub(super) fn verify(r: &Records) -> Result<()> {
    if let Some(p) = &r.ospf {
        p.verify()?;
    }
    Ok(())
}
impl Manager {
    pub(super) fn refresh_ospf(&mut self, pending: bool) -> Result<Result<()>> {
        let Some(mut p) = self.state.routes.as_ref().and_then(|r| r.ospf.clone()) else {
            return Ok(Ok(()));
        };
        if let Err(e) = recovery::Records::bound(Some(&p)) {
            return Ok(Err(e));
        }
        let version = self.state.active().id;
        let end = self.state.pending.as_ref().map(|p| p.deadline_ms);
        let budget = self.budget;
        p.refresh(
            pending,
            version,
            |progress| {
                self.state.routes.as_mut().unwrap().ospf = Some(progress.clone());
                self.store.save(&self.state).map_err(SaveError::into_io)
            },
            || {
                if pending
                    && (budget.is_some_and(|(s, t)| s.elapsed() >= t)
                        || end.is_some_and(|t| super::wall_ms().map_or(true, |n| n >= t)))
                {
                    return Err(std::io::Error::other("OSPF confirmation deadline reached"));
                }
                Ok(())
            },
        )
    }
    pub(super) fn ospf_stage(
        &mut self,
        undo: bool,
        permit: impl FnMut() -> Result<()>,
    ) -> Result<Result<()>> {
        let Some(p) = self.state.routes.as_ref().and_then(|r| r.ospf.as_ref()) else {
            return Ok(Ok(()));
        };
        let Some(mut j) = p.journal.clone() else {
            return Ok(Ok(()));
        };
        if !undo && let Err(e) = recovery::ready(&j.desired) {
            return Ok(Err(e));
        }
        if let Err(e) = recovery::Records::bound(Some(p)) {
            return Ok(Err(e));
        }
        let binding = p.binding.clone();
        let owned = p.owned.clone();
        j.run(
            &binding,
            &owned,
            undo,
            |progress| {
                self.state
                    .routes
                    .as_mut()
                    .unwrap()
                    .ospf
                    .as_mut()
                    .unwrap()
                    .journal = Some(progress.clone());
                self.store.save(&self.state).map_err(SaveError::into_io)
            },
            permit,
        )
    }
}

/// 连接线程独立查询邻居、接口、协议 RIB 和指定目的的内核选路；版本来自管理线程采样。
pub(crate) fn view(
    f: ospf::Family,
    dest: Option<std::net::IpAddr>,
    state: Option<&recovery::Records>,
    version: u64,
) -> Result<serde_json::Value> {
    let instance = state.and_then(|p| {
        p.journal
            .as_ref()
            .map(|j| &j.desired)
            .unwrap_or(&p.owned)
            .get(&f)
    });
    let mut v = serde_json::json!({"family":f,"version":version,"configured":instance});
    if let Some(p) = state
        && instance.is_some()
    {
        for field in ["neighbor", "interface", "route"] {
            v[field] = p.binding.operational(f, field)?;
        }
    }
    if let Some(ip) = dest {
        if ip.is_ipv4() != (f == ospf::Family::V2) {
            return Err(std::io::Error::other("destination family mismatch"));
        }
        v["kernel"] = serde_json::json!(crate::iproute2::rows(&[
            "-j",
            "route",
            "get",
            &ip.to_string()
        ])?);
    }
    Ok(v)
}
