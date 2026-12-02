//! 实验仲裁器将物理隔离、持久角色决定、独立证据与端口重接串行处理。
use super::*;
use crate::{
    ha::{
        authority::{ClockSample, Command},
        gate::{Fencer, TopologyId},
    },
    service::{ArbiterSocket, Request},
};

/// 两端各存一份。任一方的证据滞后或缺失时停止授权并保留现场。
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    checkpoint: Checkpoint,
    topology: TopologyId,
}

pub(super) fn serve(dir: &Path, cfg: Config, store: Store, seed: Checkpoint) -> Result<()> {
    let [a, b] = &cfg.nodes;
    let ns = |n: &Node| {
        n.netns
            .clone()
            .ok_or_else(|| Error::other("both routers require named lab namespaces"))
    };
    let fencer = Fencer::open(
        cfg.fence_netns.as_deref().unwrap(),
        [&ns(a)?, &ns(b)?],
        [a.ports.clone(), b.ports.clone()],
    )?;
    let ids = cfg.ids();
    let (mut authority, mut stores, mut witness) = restore(store, [a, b], seed)?;
    // 重启从独立证据恢复后重新验证业务路径。无主时隔离两端。
    // 接线中断时统一保持隔离，管理通道可用于核对后按同一任期显式重接。
    let topology = fencer.inspect()?;
    if witness.as_ref().is_some_and(|w| w.topology != topology) {
        return Err(Error::other(
            "fencing topology differs from last role witness",
        ));
    }
    let role = authority.status()?.role;
    match role
        .owner
        .as_ref()
        .and_then(|n| ids.iter().position(|id| id == n))
    {
        None => {
            fencer.fence(0, &topology)?;
            fencer.fence(1, &topology)?;
        }
        Some(i) => {
            fencer.fence(1 - i, &topology)?;
            if !fencer.online(i, &topology)? {
                fencer.fence(i, &topology)?;
            }
        }
    }
    let socket = ArbiterSocket::cluster(dir, authority.store_mut(), &ids)?;
    let mut uncertain = false;
    socket.serve(|req| {
        if uncertain {
            return Err(Error::other("fenced role decision requires recovery"));
        }
        let (node, expected, rejoin) = match req {
            Request::Status => return status(&authority),
            Request::FromNode(node, cmd) => {
                if let Command::Register { caller, .. }
                | Command::Activate { caller, .. }
                | Command::ConfirmAs { caller, .. }
                | Command::Cancel { caller, .. } = &*cmd
                    && caller.owner.as_ref() != Some(&node)
                {
                    return Err(Error::other("caller differs from bound node endpoint"));
                }
                if matches!(*cmd, Command::Handover { .. } | Command::Confirm { .. }) {
                    return Err(Error::other(
                        "operation requires fenced promotion or identified confirmation",
                    ));
                }
                let prior = authority.status()?.checkpoint;
                let result = authority.decide(*cmd, ClockSample::linux()?);
                // 被拒绝的命令也可能先推进到期决定；每个新指纹须与两端证据一起发布。
                uncertain = true;
                let current = authority.status()?.checkpoint;
                if current != prior {
                    let next = Witness {
                        checkpoint: current,
                        topology: topology.clone(),
                    };
                    for s in &mut stores {
                        s.save_ha(Kind::Fence, &next).map_err(SaveError::into_io)?;
                    }
                    witness = Some(next);
                }
                uncertain = false;
                return Ok(serde_json::to_value(result?)?);
            }
            Request::Promote { node, expected } => (node, expected, false),
            Request::Rejoin { node, expected } => (node, expected, true),
            _ => return Err(Error::other("unsupported arbiter operation")),
        };
        let i = ids
            .iter()
            .position(|id| *id == node)
            .ok_or_else(|| Error::other("unknown cluster node"))?;
        let prior = authority.status()?;
        if prior.role != expected {
            return Err(Error::other("role changed since request was prepared"));
        }
        if rejoin && (prior.role.owner.as_ref() == Some(&node) || prior.role.owner.is_none()) {
            return Err(Error::other("operation requires a standby node"));
        }
        let topology = fencer.inspect()?;
        if witness.as_ref().is_some_and(|w| w.topology != topology) {
            return Err(Error::other(
                "fencing topology differs from last role witness",
            ));
        }
        if prior.role.owner.as_ref() == Some(&node) {
            // 同任期的恢复不分配新任期，健康主机也不因重复请求中断转发。
            if !fencer.online(i, &topology)? {
                fencer.fence(1 - i, &topology)?;
                let gate = fencer.park(i, &topology)?;
                protect_sessions(&gate, &cfg, &ids, &node)?;
                fencer.reconnect(i, &topology, &gate, Some(prior.role.term))?;
            }
            return status(&authority);
        }
        let parked = fencer.park(i, &topology)?;
        {
            let vips = protect_sessions(&parked, &cfg, &ids, &node)?;
            if !vips.is_empty() {
                Store::read_at::<crate::ha::node::Journal>(&cfg.nodes[i].dir, Kind::Node)?
                    .check_rejoin(&vips)?;
            }
            fencer.check_standby_addresses(i, &vips)?;
        }
        if rejoin {
            fencer.reconnect(i, &topology, &parked, None)?;
        } else {
            fencer.fence(1 - i, &topology)?;
            // 自此至两份证据同步成功期间，不确定结果不能重试为另一笔换任。
            uncertain = true;
            let decision = authority.decide(
                Command::Handover {
                    previous: prior.role,
                    next: node,
                },
                ClockSample::linux()?,
            )?;
            let next = Witness {
                checkpoint: decision.checkpoint,
                topology: topology.clone(),
            };
            for s in &mut stores {
                if witness.is_some() {
                    s.save_ha(Kind::Fence, &next)
                } else {
                    s.create_ha(Kind::Fence, &next)
                }
                .map_err(SaveError::into_io)?;
            }
            witness = Some(next);
            uncertain = false;
            fencer.reconnect(i, &topology, &parked, Some(decision.role.term))?;
        }
        status(&authority)
    })
}

/// 复接前读取两份副本的基线和候选，用内核已有规则补齐上一轮尚未清理的对端。
fn protect_sessions(
    gate: &crate::ha::gate::ForwardGate,
    cfg: &Config,
    ids: &[String; 2],
    node: &str,
) -> Result<std::collections::BTreeSet<std::net::IpAddr>> {
    let (mut peers, _) = gate.session_state()?;
    let mut vips = std::collections::BTreeSet::new();
    for (idx, n) in cfg.nodes.iter().enumerate() {
        let (addrs, neighbors) = super::super::replica::Replica::reconnect_addresses(
            &n.dir,
            &cfg.cluster,
            &n.id,
            &ids[1 - idx],
            node,
        )?;
        vips.extend(addrs);
        peers.extend(neighbors);
    }
    if !peers.is_empty() {
        gate.sessions(&peers, crate::ha::node::SessionMode::Blocked)?;
    }
    Ok(vips)
}

/// 先只读核对两份独立证据与仲裁快照。只有已核实的无主初始状态才能新建证据目录。
fn restore(
    store: Store,
    nodes: [&Node; 2],
    seed: Checkpoint,
) -> Result<(Authority, [Store; 2], Option<Witness>)> {
    let paths = nodes.map(|n| n.dir.join("role-witness"));
    let open = |p: &Path| match fs::symlink_metadata(p) {
        Ok(_) => Store::open_existing(p).map(Some),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    };
    let stores = [open(&paths[0])?, open(&paths[1])?];
    let read = |s: Option<&Store>| -> Result<Option<Witness>> {
        if let Some(s) = s
            && s.contains(Kind::Fence)?
        {
            let w = s.read_ha(Kind::Fence)?;
            s.sync_directory()?;
            return Ok(Some(w));
        }
        Ok(None)
    };
    let witness = read(stores[0].as_ref())?;
    if witness != read(stores[1].as_ref())? {
        return Err(Error::other(
            "role witnesses disagree; verify last fenced decision",
        ));
    }
    let authority = Authority::open(store, &witness.as_ref().map_or(seed, |w| w.checkpoint))?;
    let [left, right] = stores;
    let initialize = |s: Option<Store>, p: &Path| s.map_or_else(|| Store::open(p), Ok);
    Ok((
        authority,
        [initialize(left, &paths[0])?, initialize(right, &paths[1])?],
        witness,
    ))
}
