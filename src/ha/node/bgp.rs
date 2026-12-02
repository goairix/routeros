//! 节点 BGP 转换顺序。两端复制同一意图，由本机任期和内核门禁决定出站策略及 TCP 通道。
use super::{ConfigImage, Decision, Gate, ImageRef, Node, Peers, SessionMode, err, lock};
use crate::protocols::bgp::{
    Instance,
    recovery::{Records, Target},
};
use std::{collections::BTreeSet, io::Result, net::IpAddr};

fn peers(i: Option<&Instance>) -> impl Iterator<Item = IpAddr> {
    i.into_iter()
        .flat_map(|i| i.neighbors.iter().map(|p| p.address))
}
pub(super) fn preflight(
    r: &crate::routes::recovery::Records,
    base: &ConfigImage,
    candidate: &ConfigImage,
    node: &str,
) -> Result<()> {
    let old = base.local_bgp(node);
    let new = candidate.local_bgp(node);
    if old.is_none() && new.is_none() && r.bgp.is_none() {
        return Ok(());
    }
    let b = Records::bound(r.bgp.as_ref())?;
    if b.owned.instance.as_ref() != old || b.pending.is_some() {
        return Err(err("BGP baseline has not converged"));
    }
    b.verify(&b.owned)?;
    Target::after(new.cloned(), false, &candidate.local_addresses(node, false))?;
    Ok(())
}
impl<P: Peers> Node<P> {
    pub(super) fn instance(&self, id: ImageRef) -> Result<Option<Instance>> {
        Ok(ConfigImage::decode(lock(&self.replica)?.image(id)?)?
            .local_bgp(&self.name)
            .cloned())
    }
    /// 保留上次已安装的所有端点，即使候选删除邻居、进程停在任一 VTY 写入之后。
    pub(super) fn block_bgp(
        &self,
        gate: &dyn Gate,
        new: Option<&Instance>,
    ) -> Result<BTreeSet<IpAddr>> {
        let b = self.log.routes.as_ref().and_then(|r| r.bgp.as_ref());
        let mut covered = peers(new)
            .chain(peers(b.and_then(|b| b.owned.instance.as_ref())))
            .collect::<BTreeSet<_>>();
        covered.extend(gate.session_state()?.0);
        if !covered.is_empty() {
            gate.sessions(&covered, SessionMode::Blocked)?;
        }
        Ok(covered)
    }
    /// 候选授权必须同时覆盖已确认端点；确认后的永久许可只保留当前配置。
    pub(super) fn required_peers(&self, id: ImageRef, primary: bool) -> Result<BTreeSet<IpAddr>> {
        let mut required = peers(self.instance(id)?.as_ref()).collect::<BTreeSet<_>>();
        if primary
            && let Some(d) = &self.current
            && Self::pending(d).is_some_and(|r| r.ticket.candidate == id)
        {
            required.extend(peers(self.instance(d.confirmed)?.as_ref()));
        }
        Ok(required)
    }
    pub(super) fn bgp_ready(&self, id: ImageRef, primary: bool, gate: &dyn Gate) -> Result<()> {
        let instance = self.instance(id)?;
        let records = self.log.routes.as_ref().and_then(|r| r.bgp.as_ref());
        let Some(b) = records else {
            return if instance.is_none() {
                Ok(())
            } else {
                Err(err("missing BGP receipt"))
            };
        };
        if b.owned.instance != instance || b.owned.publish != primary || b.pending.is_some() {
            return Err(err("BGP publish role or target differs"));
        }
        b.verify(&b.owned)?;
        let want = self.required_peers(id, primary)?;
        let (endpoints, mode) = gate.session_state()?;
        let expected = if primary {
            SessionMode::Forwarding
        } else {
            SessionMode::Listening
        };
        if !want.is_subset(&endpoints) || (!want.is_empty() && mode != expected) {
            return Err(err("BGP session authorization differs"));
        }
        Ok(())
    }
    /// 先回读受管策略，销毁旧连接后才放行 TCP。主机的每一个写入还要通过当前任期与转发实况核验。
    pub(super) fn apply_bgp(
        &mut self,
        id: ImageRef,
        d: &Decision,
        gate: &dyn Gate,
        covered: &BTreeSet<IpAddr>,
        publish: bool,
        offline: bool,
    ) -> Result<()> {
        let instance = self.instance(id)?;
        let old = self.log.routes.as_ref().and_then(|r| r.bgp.as_ref());
        if old.is_none() && instance.is_none() && covered.is_empty() {
            return Ok(());
        }
        let target = Target::local(instance, publish)?;
        let mut b = Records::bound(old)?;
        let pending = publish && !offline && Self::pending(d).is_some();
        let early = self.bounds.map(|b| b.early);
        let forwarding = || {
            if publish && (!gate.active(pending.then_some(id.version))? || !gate.connected()?) {
                return Err(err("BGP publication requires live forwarding"));
            }
            Ok(())
        };
        forwarding()?;
        // 写入期间 TCP 已封锁；逐步检查任期，放行前再从内核核对转发。
        let mut permit = || {
            if offline {
                return Ok(());
            }
            let current = self.io.decide(crate::ha::authority::Command::Tick)?;
            if current.role != d.role
                || (if publish {
                    Self::target(&current)
                } else {
                    current.confirmed
                }) != id
                || (pending && early.is_none_or(|t| std::time::Instant::now() >= t))
            {
                return Err(err("BGP role, deadline or version changed"));
            }
            Ok(())
        };
        let mut save = |b: &Records| {
            Self::persist(&self.replica, &mut self.log, &mut self.fault, |s| {
                s.routes.as_mut().expect("checked route journal").bgp = Some(b.clone())
            })
        };
        permit()?;
        b.converge(&target, &mut save, &mut permit)?;
        b.verify(&target)?;
        b.owned = target;
        save(&b)?;
        for peer in peers(b.owned.instance.as_ref()) {
            permit()?;
            crate::protocols::bgp::frr::reset_peer(&b.binding, peer)?;
        }
        gate.reset_sessions(covered)?;
        permit()?;
        forwarding()?;
        // 候选期保留旧端点在同一期限内；仲裁确认后才缩小隔离集合。
        let endpoints = if pending {
            covered.clone()
        } else {
            peers(b.owned.instance.as_ref()).collect()
        };
        gate.sessions(
            &endpoints,
            if publish {
                SessionMode::Forwarding
            } else {
                SessionMode::Listening
            },
        )?;
        if b.owned.instance.is_none() && !pending {
            self.save(|s| s.routes.as_mut().unwrap().bgp = None)?;
        }
        Ok(())
    }
}
