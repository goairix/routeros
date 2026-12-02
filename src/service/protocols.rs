//! 单机协议事务与共享快照的衔接。协议变更必须在地址就绪后执行，在移除依赖地址之前恢复。
use super::{Manager, Records, SaveError};
use crate::protocols::{Patch, bgp};
use crate::{
    protocols::ospf::{self, Nodes, recovery},
    transaction::Config,
};
use std::io::{Error, Result};

pub(super) fn check_binding(
    raw: &serde_json::value::RawValue,
    records: Option<&Records>,
) -> Result<()> {
    let patch = Patch::parse(raw)?;
    if patch.has_bgp() {
        bgp::recovery::Records::bound(records.and_then(|r| r.bgp.as_ref()))?;
    }
    if patch.ospf_config()?.is_some() {
        recovery::Records::bound(records.and_then(|r| r.ospf.as_ref()))?;
    }
    Ok(())
}

pub(super) fn prepare(
    r: &mut Records,
    config: &mut Config,
    version: u64,
    explicit: bool,
    addresses: &[crate::interfaces::address::Address],
) -> Result<()> {
    let raw = explicit.then(|| config.get("protocols")).flatten();
    let input = raw.map(|r| Patch::parse(r)).transpose()?;
    let explicit_bgp = input.as_ref().is_some_and(Patch::has_bgp);
    let ospf_config = input.map(Patch::ospf_config).transpose()?.flatten();
    let mut normalized = serde_json::Map::new();
    if explicit_bgp || r.bgp.is_some() {
        let mut b = bgp::recovery::Records::bound(r.bgp.as_ref())?;
        let baseline = b
            .owned
            .instance
            .clone()
            .map(|i| bgp::Nodes::from([("local".into(), i)]))
            .unwrap_or_default();
        let want = if explicit_bgp {
            bgp::desired(config, &baseline, &["local"])?
        } else {
            baseline
        }
        .remove("local");
        if let Some(i) = &want {
            normalized.insert("bgp".into(), serde_json::to_value(i)?);
        }
        b.prepare(
            version,
            bgp::recovery::Target::after(want, true, addresses)?,
        )?;
        r.bgp = Some(b);
    }
    if ospf_config.is_some() || r.ospf.is_some() {
        let mut p = recovery::Records::bound(r.ospf.as_ref())?;
        let base = Nodes::from([("local".to_string(), p.owned.clone())]);
        let mut nodes = if let Some(ospf_config) = ospf_config {
            ospf::desired(&ospf_config, &base, &["local"])?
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
        normalized.extend(serde_json::to_value(want)?.as_object().unwrap().clone());
        r.ospf = Some(p);
    }
    if explicit || r.bgp.is_some() || r.ospf.is_some() {
        config.insert(
            "protocols".into(),
            serde_json::value::to_raw_value(
                &serde_json::json!({"format":1,"nodes":{"local":normalized}}),
            )?,
        );
    }
    Ok(())
}
pub(super) fn verify(r: &Records) -> Result<()> {
    if let Some(b) = &r.bgp {
        b.verify(b.target())?;
    }
    if let Some(p) = &r.ospf {
        p.verify()?;
    }
    Ok(())
}
impl Manager {
    /// 定时检查和显式 reconcile 共用同一截止时间，每个协议分别报告恢复结果。
    pub(super) fn refresh_protocols(&mut self, pending: bool) -> Result<()> {
        let end = self.state.pending.as_ref().map(|p| p.deadline_ms);
        let budget = self.budget;
        self.bgp_error = self
            .bgp_stage(false, || {
                if end.is_some_and(|t| super::wall_ms().map_or(true, |now| now >= t))
                    || budget.is_some_and(|(start, limit)| start.elapsed() >= limit)
                {
                    return Err(Error::other("BGP candidate expired"));
                }
                Ok(())
            })?
            .err()
            .map(|e| e.to_string());
        self.ospf_error = self
            .refresh_ospf(pending)?
            .and_then(|()| {
                if let Some(p) = self.state.routes.as_ref().and_then(|r| r.ospf.as_ref()) {
                    p.verify()?;
                }
                Ok(())
            })
            .err()
            .map(|e| e.to_string());
        Ok(())
    }
    /// 将逐项回执与共享版本一起原子保存；无法持久化时整次操作停止。
    pub(super) fn bgp_stage(
        &mut self,
        undo: bool,
        permit: impl FnMut() -> Result<()>,
    ) -> Result<Result<()>> {
        let Some(mut b) = self.state.routes.as_ref().and_then(|r| r.bgp.clone()) else {
            return Ok(Ok(()));
        };
        let want = if undo { &b.owned } else { b.target() }.clone();
        if !undo {
            match bgp::recovery::Target::local(want.instance.clone(), want.publish) {
                Ok(actual) if actual.uplinks != want.uplinks => {
                    return Ok(Err(Error::other(
                        "BGP neighbor uplinks changed after preflight",
                    )));
                }
                Err(e) => return Ok(Err(e)),
                _ => (),
            }
        }
        let mut storage_error = None;
        let applied = b.converge(
            &want,
            |progress| {
                self.state.routes.as_mut().unwrap().bgp = Some(progress.clone());
                self.store.save(&self.state).map_err(|e| {
                    let error = e.into_io();
                    storage_error = Some(error.to_string());
                    error
                })
            },
            permit,
        );
        if let Some(reason) = storage_error {
            return Err(Error::other(reason));
        }
        Ok(applied)
    }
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

/// 只查询本节点受管邻居。发布权限同时要求本机回执与运行策略一致。
pub(crate) fn bgp_view(
    peer: std::net::IpAddr,
    dest: Option<std::net::IpAddr>,
    state: Option<&bgp::recovery::Records>,
    version: u64,
) -> Result<serde_json::Value> {
    let p = state.ok_or_else(|| Error::other("no managed BGP instance"))?;
    let t = p.target();
    let neighbor = t
        .instance
        .as_ref()
        .and_then(|i| i.neighbors.iter().find(|n| n.address == peer))
        .ok_or_else(|| Error::other("unknown managed BGP neighbor"))?;
    let mut v = bgp::frr::read_peer(&p.binding, peer)
        .map_err(|e| Error::other(format!("BGP neighbor {peer} at version {version}: {e}")))?;
    v["version"] = serde_json::json!(version);
    v["configured"] = serde_json::json!(neighbor);
    match p.verify(t) {
        Ok(()) => v["publish_permitted"] = serde_json::json!(t.publish),
        Err(e) => {
            v["publish_permitted"] = serde_json::Value::Null;
            v["readback_error"] = serde_json::json!(e.to_string());
        }
    }
    if let Some(ip) = dest {
        if ip.is_ipv4() != peer.is_ipv4() {
            return Err(Error::other("destination family mismatch"));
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
