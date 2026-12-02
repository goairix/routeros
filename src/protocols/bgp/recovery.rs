//! BGP 的逐项写入和恢复。每次变更先保存前后投影，再从锁定的 VTY 会话核验现场。
//! 节点只保存本机配置证据，角色、候选版本和截止时间由上层在每次写入前核对。
use super::{
    Instance,
    frr::{self, Line, Running},
};
use crate::protocols::frr::Binding;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::{Error, Result},
};

/// 策略编译所需的本机上联及发布授权。邻居会话始终保留独立入站策略。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub instance: Option<Instance>,
    pub uplinks: BTreeSet<String>,
    pub publish: bool,
}
impl Target {
    pub fn local(instance: Option<Instance>, publish: bool) -> Result<Self> {
        Self::after(instance, publish, &[])
    }
    /// 预检时允许同一事务新增直连地址。执行阶段不传候选地址，实际出口仍须与预检一致。
    pub(crate) fn after(
        instance: Option<Instance>,
        publish: bool,
        addresses: &[crate::interfaces::address::Address],
    ) -> Result<Self> {
        let mut uplinks = BTreeSet::new();
        if let Some(i) = &instance {
            for n in &i.neighbors {
                let planned = addresses
                    .iter()
                    .filter(|a| n.interface.as_ref().is_none_or(|dev| *dev == a.dev))
                    .filter(|a| match (a.cidr.ip, n.address) {
                        (std::net::IpAddr::V4(local), std::net::IpAddr::V4(peer)) => {
                            local != peer
                                && (local.to_bits() ^ peer.to_bits()).leading_zeros()
                                    >= a.cidr.len.into()
                        }
                        (std::net::IpAddr::V6(local), std::net::IpAddr::V6(peer)) => {
                            local != peer
                                && (local.to_bits() ^ peer.to_bits()).leading_zeros()
                                    >= a.cidr.len.into()
                        }
                        _ => false,
                    })
                    .max_by_key(|a| a.cidr.len);
                if let Some(a) = planned {
                    uplinks.insert(a.dev.clone());
                    continue;
                }
                let addr = n.address.to_string();
                let mut args = vec!["-j", "route", "get", &addr];
                if let Some(dev) = &n.interface {
                    args.extend(["oif", dev]);
                }
                let rows = crate::iproute2::rows(&args)?;
                let row = rows
                    .first()
                    .ok_or_else(|| Error::other("BGP neighbor route missing"))?;
                if row.get("gateway").is_some() || row["type"] == "local" {
                    return Err(Error::other(format!(
                        "BGP peer {addr} is not directly connected"
                    )));
                }
                let dev = row["dev"]
                    .as_str()
                    .ok_or_else(|| Error::other("missing BGP uplink"))?;
                if n.interface.as_ref().is_some_and(|s| s != dev) {
                    return Err(Error::other("BGP peer interface differs"));
                }
                uplinks.insert(dev.into());
            }
        }
        Ok(Self {
            instance,
            uplinks,
            publish,
        })
    }
    fn ordered(&self) -> Result<Vec<Line>> {
        Running::ordered(self.instance.as_ref(), self.publish, &self.uplinks)
    }
    fn running(&self) -> Result<Running> {
        Ok(Running(self.ordered()?.into_iter().collect()))
    }
}

/// 单个 VTY 配置命令；删除实例、邻居或策略子句时 FRR 会一起清理其子项。
#[derive(Clone)]
struct Change {
    context: Vec<String>,
    command: String,
    after: Running,
}
fn remove(current: &Running, item: &Line) -> Change {
    let mut after = current.clone();
    let command = if item.context.is_empty()
        && (item.text.starts_with("router bgp ") || item.text.starts_with("route-map "))
    {
        after.0.retain(|i| i.context.first() != Some(&item.text));
        format!("no {}", item.text)
    } else if item.text.starts_with("neighbor ") && item.text.contains(" remote-as ") {
        let peer = item.text.split_whitespace().nth(1).unwrap();
        let prefix = format!("neighbor {peer} ");
        after
            .0
            .retain(|i| i.context.first() != item.context.first() || !i.text.starts_with(&prefix));
        format!("no neighbor {peer}")
    } else if let Some(rest) = item.text.strip_prefix("no ") {
        rest.into()
    } else {
        format!("no {}", item.text)
    };
    after.0.remove(item);
    Change {
        context: item.context.clone(),
        command,
        after,
    }
}
fn key(line: &Line) -> String {
    let words = line.text.split_whitespace().collect::<Vec<_>>();
    match words.as_slice() {
        ["neighbor", peer, "route-map", _, dir] => format!("neighbor {peer} {dir}"),
        ["redistribute", source, "route-map", _] => format!("redistribute {source}"),
        ["bgp", "router-id", _] => "bgp router-id".into(),
        ["neighbor", peer, field @ ("remote-as" | "interface"), _] => {
            format!("neighbor {peer} {field}")
        }
        _ => line.text.clone(),
    }
}
/// 先创建新过滤并切换引用，再拆除旧过滤。更换 AS 时先删除所属的旧实例或邻居。
fn next(current: &Running, ordered: &[Line]) -> Option<Change> {
    let goal: BTreeSet<_> = ordered.iter().cloned().collect();
    for item in &current.0 {
        if !goal.contains(item)
            && (item.text.starts_with("router bgp ")
                || item.text.starts_with("neighbor ") && item.text.contains(" remote-as "))
        {
            return Some(remove(current, item));
        }
    }
    for item in ordered {
        if !current.0.contains(item) {
            let mut after = current.clone();
            after
                .0
                .retain(|i| i.context != item.context || key(i) != key(item));
            after.0.insert(item.clone());
            return Some(Change {
                context: item.context.clone(),
                command: item.text.clone(),
                after,
            });
        }
    }
    let obsolete = current.0.difference(&goal).collect::<Vec<_>>();
    // 先移除引用，再删除整条 route-map 子句；最后才删除前缀和 AS 路径列表。
    obsolete
        .into_iter()
        .min_by_key(|i| {
            if i.context
                .first()
                .is_some_and(|s| s.starts_with("router bgp "))
            {
                0
            } else if i.text.starts_with("route-map ") {
                1
            } else {
                2
            }
        })
        .map(|i| remove(current, i))
}
/// 写意图包含已核实的投影和唯一可能的新投影，进程在回执之前退出时可安全续行。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Records {
    pub binding: Binding,
    generation: String,
    pub owned: Target,
    pub pending: Option<(u64, Target)>,
    observed: Running,
    writing: Option<Running>,
}
impl Records {
    pub fn bound(existing: Option<&Self>) -> Result<Self> {
        let path = std::env::var_os("ROUTEROS_FRR_DIR")
            .ok_or_else(|| Error::other("eBGP backend not bound: set ROUTEROS_FRR_DIR"))?;
        let binding = Binding::open(std::path::Path::new(&path))?;
        if let Some(p) = existing {
            if p.binding != binding {
                return Err(Error::other("BGP management binding changed"));
            }
            return Ok(p.clone());
        }
        if !frr::read_running(&binding)?.0.is_empty() {
            return Err(Error::other("external BGP instance or policy exists"));
        }
        let generation = binding.daemon_generation("bgpd")?;
        Ok(Self {
            binding,
            generation,
            owned: Target::default(),
            pending: None,
            observed: Running::default(),
            writing: None,
        })
    }
    pub fn prepare(&mut self, version: u64, target: Target) -> Result<()> {
        if self.pending.is_some() {
            return Err(Error::other("BGP transaction unresolved"));
        }
        self.verify(&self.owned)?;
        target.ordered()?;
        self.pending = Some((version, target));
        Ok(())
    }
    pub fn verify(&self, target: &Target) -> Result<()> {
        if self.binding.daemon_generation("bgpd")? != self.generation {
            return Err(Error::other("BGP daemon generation changed"));
        }
        if self.writing.is_some() || self.observed != target.running()? {
            return Err(Error::other("BGP transaction readback incomplete"));
        }
        let actual = frr::read_running(&self.binding)?;
        if actual != self.observed {
            return Err(Error::other(format!(
                "external BGP change: unexpected {:?}, missing {:?}",
                actual.0.difference(&self.observed.0).next(),
                self.observed.0.difference(&actual.0).next()
            )));
        }
        Ok(())
    }
    pub fn target(&self) -> &Target {
        self.pending.as_ref().map_or(&self.owned, |(_, t)| t)
    }
    pub fn confirm(&mut self) {
        if let Some((_, target)) = self.pending.take() {
            self.owned = target;
        }
    }
    pub fn validate(&self) -> Result<()> {
        self.owned.ordered()?;
        if let Some((_, t)) = &self.pending {
            t.ordered()?;
        }
        Ok(())
    }
    /// 将现场推进至候选或已确认目标。磁盘保存、代次证据或任期检查失败都会终止后续写入。
    pub fn converge(
        &mut self,
        target: &Target,
        mut save: impl FnMut(&Self) -> Result<()>,
        mut permit: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        Self::bound(Some(self))?;
        let ordered = target.ordered()?;
        let stamp = self.binding.daemon_generation("bgpd")?;
        let actual = frr::read_running(&self.binding)?;
        if stamp != self.generation {
            if !actual.0.is_empty()
                && actual != self.observed
                && self.writing.as_ref() != Some(&actual)
            {
                return Err(Error::other("restarted bgpd has foreign configuration"));
            }
            self.observed = actual.clone();
            self.writing = None;
            self.generation = stamp;
            save(self)?;
        } else if actual != self.observed && self.writing.as_ref() != Some(&actual) {
            let extra = actual.0.difference(&self.observed.0).next();
            let missing = self.observed.0.difference(&actual.0).next();
            return Err(Error::other(format!(
                "external BGP change: unexpected {extra:?}, missing {missing:?}"
            )));
        } else if self.writing.is_some() {
            self.observed = actual;
            self.writing = None;
            save(self)?;
        }
        while let Some(step) = next(&self.observed, &ordered) {
            permit()?;
            self.writing = Some(step.after.clone());
            save(self)?;
            let mut session = self.binding.session("bgpd")?;
            session.cmd("configure terminal")?;
            if Running::parse(&session.cmd("do write terminal")?)? != self.observed {
                return Err(Error::other("BGP changed before managed write"));
            }
            for ctx in step.context {
                session.cmd(&ctx)?;
            }
            permit()?;
            session.cmd(&step.command)?;
            let readback = Running::parse(&session.cmd("do write terminal")?)?;
            if readback != step.after {
                return Err(Error::other(format!(
                    "BGP readback after {} differs: missing {:?}, unexpected {:?}",
                    step.command,
                    step.after.0.difference(&readback.0).next(),
                    readback.0.difference(&step.after.0).next()
                )));
            }
            self.observed = readback;
            self.writing = None;
            save(self)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ebgp_recovery_retries_only_before_or_after_each_step() {
        let i: Instance = serde_json::from_value(json!({"router_id":"192.0.2.1","local_as":65001,"neighbors":[{"address":"192.0.2.2","remote_as":65002,"export":["198.51.100.0/24"]}]})).unwrap();
        let target = Target {
            instance: Some(i),
            uplinks: ["wan0".into()].into(),
            publish: true,
        };
        let mut actual = Running::default();
        for goal in [
            target.clone(),
            Target {
                publish: false,
                ..target
            },
            Target::default(),
        ] {
            let ordered = goal.ordered().unwrap();
            for _ in 0..200 {
                let Some(change) = next(&actual, &ordered) else {
                    break;
                };
                // 同一落盘前态重算出相同后态，收到回执后从该后态继续。
                let retry = next(&actual, &ordered).unwrap();
                assert_eq!(retry.after, change.after);
                assert_ne!(actual, change.after);
                actual = change.after;
            }
            assert_eq!(actual, goal.running().unwrap());
        }
    }
}
