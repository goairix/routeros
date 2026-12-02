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
    let witness_store = |node: &Node| {
        let path = node.dir.join("role-witness");
        if path.exists() {
            Store::open_existing(&path)
        } else {
            Store::open(&path)
        }
    };
    let mut stores = [witness_store(a)?, witness_store(b)?];
    let read = |s: &Store| -> Result<Option<Witness>> {
        if s.contains(Kind::Fence)? {
            let w = s.read_ha(Kind::Fence)?;
            s.sync_directory()?;
            Ok(Some(w))
        } else {
            Ok(None)
        }
    };
    let mut witness = read(&stores[0])?;
    if witness != read(&stores[1])? {
        return Err(Error::other(
            "role witnesses disagree; verify last fenced decision",
        ));
    }
    let mut authority = Authority::open(store, &witness.as_ref().map_or(seed, |w| w.checkpoint))?;
    let socket = ArbiterSocket::bind(dir, authority.store_mut())?;
    let mut uncertain = false;
    socket.serve(|req| {
        if uncertain {
            return Err(Error::other("fenced role decision requires recovery"));
        }
        let (node, rejoin) = match req {
            Request::Status => return status(&authority),
            Request::Promote { node } => (node, false),
            Request::Rejoin { node } => (node, true),
            _ => return Err(Error::other("unsupported arbiter operation")),
        };
        let i = ids
            .iter()
            .position(|id| *id == node)
            .ok_or_else(|| Error::other("unknown cluster node"))?;
        let prior = authority.status()?;
        if prior.role.owner.as_ref() == Some(&node) || (rejoin && prior.role.owner.is_none()) {
            return Err(Error::other("operation requires a standby node"));
        }
        let topology = fencer.inspect()?;
        if witness.as_ref().is_some_and(|w| w.topology != topology) {
            return Err(Error::other(
                "fencing topology differs from last role witness",
            ));
        }
        let parked = fencer.park(i, &topology)?;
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
