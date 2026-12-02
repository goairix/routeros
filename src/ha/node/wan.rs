//! 两端预检同一逻辑线路映像，节点只驱动本地绑定。运行态探测不产生任期和转发许可。
use super::*;
use crate::wan::recovery::Records as Wan;

fn policy(image: &ConfigImage) -> Option<&crate::wan::WanConfig> {
    image.wan.as_ref()?.policy.as_ref()
}

pub(super) fn matches(r: &Records, image: &ConfigImage, pending: bool, version: u64) -> bool {
    let Some(w) = &r.wan else {
        return policy(image).is_none();
    };
    w.target() == policy(image)
        && w.writing.is_none()
        && w.pending.as_ref().map(|p| p.0) == pending.then_some(version)
}
pub(super) fn verify(r: &Records, image: &ConfigImage) -> Result<()> {
    if let Some(w) = &r.wan {
        if w.target() != policy(image) {
            return Err(err("WAN local target differs from image"));
        }
        w.verify()?;
    } else if policy(image).is_some() {
        return Err(err("WAN ownership receipt missing"));
    }
    Ok(())
}
pub(super) fn preflight(r: &Records, image: &ConfigImage, node: &str) -> Result<()> {
    if policy(image).is_none() && r.wan.is_none() {
        return Ok(());
    }
    r.wan.as_ref().cloned().unwrap_or_default().verify()?;
    if let Some(p) = policy(image) {
        let local = p
            .nodes
            .iter()
            .find(|n| n.name == node)
            .ok_or_else(|| err("WAN node binding missing"))?;
        for line in &local.lines {
            for path in [&line.ipv4, &line.ipv6].into_iter().flatten() {
                let addrs = crate::interfaces::show(Some(&path.dev))?;
                let assigned = addrs
                    .iter()
                    .filter_map(|a| a["addr_info"].as_array())
                    .flatten()
                    .any(|a| {
                        a["local"]
                            .as_str()
                            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                            == Some(path.source)
                    });
                let planned = image
                    .local_addresses(node, false)
                    .iter()
                    .any(|a| a.dev == path.dev && a.cidr.ip == path.source);
                if !assigned && !planned {
                    return Err(err("WAN probe source missing on member"));
                }
            }
        }
    }
    Ok(())
}
impl<P: Peers> Node<P> {
    fn save_wan(&mut self, w: &Wan) -> Result<()> {
        self.save(|s| s.routes.as_mut().unwrap().wan = Some(w.clone()))
    }
    pub(super) fn apply_wan(
        &mut self,
        image: &ConfigImage,
        id: ImageRef,
        pending: bool,
    ) -> Result<()> {
        let policy = policy(image);
        let old = self.log.routes.as_ref().and_then(|r| r.wan.clone());
        if old.is_none() && policy.is_none() {
            return Ok(());
        }
        if self.log.routes.is_none() {
            return Err(err("missing local WAN ownership journal"));
        }
        let mut w = old.unwrap_or_default();
        let rollback = w.pending.as_ref().is_some_and(|(v, _)| *v != id.version);
        if pending {
            w.pending = Some((id.version, policy.cloned()));
        } else {
            w.pending = None;
            w.confirmed = policy.cloned();
        }
        self.save_wan(&w)?;
        self.refresh_wan(&mut w, rollback)
    }
    fn refresh_wan(&mut self, w: &mut Wan, rollback: bool) -> Result<()> {
        let policy = w.target().cloned();
        w.apply(
            policy.as_ref(),
            &self.name,
            &mut self.wan_runtime,
            rollback,
            |next| {
                Self::persist(&self.replica, &mut self.log, &mut self.fault, |s| {
                    s.routes.as_mut().unwrap().wan = Some(next.clone())
                })
            },
        )
    }
    /// 既有内核门禁独立决定能否中转客户端报文。运行循环不能凭探测结果打开门禁。
    pub(super) fn monitor_wan(&mut self) -> Result<()> {
        if let Some(mut w) = self.log.routes.as_ref().and_then(|r| r.wan.clone())
            && self.log.applying.is_none()
            && w.target().is_some()
        {
            let d = self
                .current
                .clone()
                .ok_or_else(|| err("missing WAN role"))?;
            let primary = d.role.owner.as_ref() == Some(&self.name);
            let id = if primary {
                Self::target(&d)
            } else {
                d.confirmed
            };
            if self.log.applied != Some(id) {
                return Ok(());
            }
            let _gate = if primary {
                self.io.gate(d.role.term)?
            } else {
                self.io.standby_gate()?
            };
            self.refresh_wan(&mut w, false)?;
        }
        Ok(())
    }
}
