//! 备机的持久正文和暂存回执。仅保存逻辑配置，本机内核所有权独立记录。
use super::{
    ConfigImage,
    authority::{ImageRef, Phase, Receipt, Record, Ticket},
    digest,
    wire::IMAGE_LIMIT,
};
use crate::store::{HaSnapshot, SaveError, Store};
use serde::{Deserialize, Serialize};
use std::io::{Error, Result};

/// JSON 字符串可逐字节恢复原 UTF-8 正文，不会在保存时改写大数或空白。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    id: ImageRef,
    text: String,
}
impl Image {
    fn new(id: ImageRef, bytes: &[u8]) -> Result<Self> {
        verify(id, bytes)?;
        Ok(Self {
            id,
            text: std::str::from_utf8(bytes).map_err(Error::other)?.to_owned(),
        })
    }
}
fn verify(id: ImageRef, bytes: &[u8]) -> Result<()> {
    if bytes.len() > IMAGE_LIMIT || digest(bytes) != id.digest {
        return Err(Error::other("replica image length or digest mismatch"));
    }
    ConfigImage::decode(bytes)?;
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Staged {
    ticket: Ticket,
    candidate: Image,
}

/// high_water 和 term 在清理后保留，迟到的暂存不能复活旧版本。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    coordinated: bool,
    cluster: String,
    node: String,
    peer: String,
    base: Image,
    high_water: u64,
    term: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    staged: Option<Staged>,
}
impl State {
    fn check_ticket(&self, t: &Ticket) -> Result<()> {
        if t.origin.cluster != self.cluster
            || !((t.origin.owner.as_ref() == Some(&self.peer) && t.standby == self.node)
                || (t.origin.owner.as_ref() == Some(&self.node) && t.standby == self.peer))
            || t.origin.term == 0
            || t.request.is_empty()
            || t.base.version >= t.candidate.version
            || t.seconds == 0
            || t.seconds
                .checked_mul(1000)
                .is_none_or(|ms| ms > t.deadline_ms)
        {
            return Err(Error::other("invalid replica ticket or participant"));
        }
        Ok(())
    }
    fn validate(&self, cluster: &str, node: &str, peer: &str) -> Result<()> {
        if self.cluster != cluster
            || self.node != node
            || self.peer != peer
            || cluster.is_empty()
            || node.is_empty()
            || peer.is_empty()
            || node == peer
            || self.high_water < self.base.id.version
        {
            return Err(Error::other("replica binding or high water mismatch"));
        }
        let verify_local = |image: &Image| -> Result<()> {
            verify(image.id, image.text.as_bytes())?;
            ConfigImage::decode(image.text.as_bytes())?.validate_members(node, peer)
        };
        verify_local(&self.base)?;
        if let Some(s) = &self.staged {
            self.check_ticket(&s.ticket)?;
            if s.ticket.base != self.base.id
                || s.ticket.origin.term != self.term
                || s.ticket.candidate != s.candidate.id
                || s.candidate.id.version != self.high_water
            {
                return Err(Error::other("inconsistent staged replica"));
            }
            verify_local(&s.candidate)?;
        }
        Ok(())
    }
}

/// Store 的独占锁一直持有到副本关闭。持久性不确定后只允许严格重开。
pub struct Replica {
    store: Store,
    state: State,
    frozen: bool,
}
impl Replica {
    /// 从两端已核实的同一基线显式创建，初始高水位包含曾回滚的编号。
    pub fn create(
        mut store: Store,
        cluster: &str,
        node: &str,
        peer: &str,
        id: ImageRef,
        bytes: &[u8],
        high_water: u64,
    ) -> Result<Self> {
        let state = State {
            coordinated: false,
            cluster: cluster.into(),
            node: node.into(),
            peer: peer.into(),
            base: Image::new(id, bytes)?,
            high_water,
            term: 0,
            staged: None,
        };
        state.validate(cluster, node, peer)?;
        store
            .create_ha(HaSnapshot::Replica, &state)
            .map_err(SaveError::into_io)?;
        Ok(Self {
            store,
            state,
            frozen: false,
        })
    }
    pub fn open(store: Store, cluster: &str, node: &str, peer: &str) -> Result<Self> {
        let state: State = store.read_ha(HaSnapshot::Replica)?;
        state.validate(cluster, node, peer)?;
        store.sync_directory()?;
        Ok(Self {
            store,
            state,
            frozen: false,
        })
    }
    /// 老副本仅首次升级可创建节点日志。一旦标记持久化，重开不得补建丢失的发送意图。
    pub(super) fn bind_coordinator(&mut self, arbiter: &std::path::Path) -> Result<()> {
        use super::node::Journal;
        if !self.state.coordinated && !self.store.contains(HaSnapshot::Node)? {
            self.store
                .create_ha(HaSnapshot::Node, &Journal::new(arbiter))
                .map_err(SaveError::into_io)?;
        }
        let j: Journal = self.store.read_ha(HaSnapshot::Node)?;
        if j.arbiter() != arbiter {
            return Err(Error::other("HA coordinator binding differs"));
        }
        self.store.sync_directory()?;
        if !self.state.coordinated {
            let mut next = self.state.clone();
            next.coordinated = true;
            self.save(next)?;
        }
        Ok(())
    }
    /// 仲裁器持有复接端的门禁锁，读取两端尚可应用的正文，核对潜在 VIP 和本机 BGP 对端。
    #[cfg(target_os = "linux")]
    pub(super) fn reconnect_addresses(
        dir: &std::path::Path,
        cluster: &str,
        node: &str,
        peer: &str,
        target: &str,
    ) -> Result<(
        std::collections::BTreeSet<std::net::IpAddr>,
        std::collections::BTreeSet<std::net::IpAddr>,
    )> {
        let s: State = Store::read_at(dir, HaSnapshot::Replica)?;
        s.validate(cluster, node, peer)?;
        let mut vips = std::collections::BTreeSet::new();
        let mut peers = std::collections::BTreeSet::new();
        for image in std::iter::once(&s.base).chain(s.staged.iter().map(|s| &s.candidate)) {
            let image = ConfigImage::decode(image.text.as_bytes())?;
            if let Some(b) = image.local_bgp(target) {
                peers.extend(b.neighbors.iter().map(|n| n.address));
            }
            if let Some(a) = image.addresses {
                vips.extend(a.vip.into_iter().map(|a| a.cidr.ip));
            }
        }
        Ok((vips, peers))
    }
    pub(super) fn peer(&self) -> &str {
        &self.state.peer
    }
    pub(super) fn store(&mut self) -> &mut Store {
        &mut self.store
    }
    pub(super) fn staged(&self) -> Option<&Ticket> {
        self.state.staged.as_ref().map(|s| &s.ticket)
    }
    pub fn base(&self) -> ImageRef {
        self.state.base.id
    }
    pub fn high_water(&self) -> u64 {
        self.state.high_water
    }
    /// 返回已核实版本的原字节。调用方须自行验证当前仲裁决定。
    pub fn image(&self, id: ImageRef) -> Result<&[u8]> {
        self.ready()?;
        if self.state.base.id == id {
            return Ok(self.state.base.text.as_bytes());
        }
        self.state
            .staged
            .as_ref()
            .filter(|s| s.candidate.id == id)
            .map(|s| s.candidate.text.as_bytes())
            .ok_or_else(|| Error::other("image unavailable"))
    }
    fn ready(&self) -> Result<()> {
        if self.frozen {
            Err(Error::other("replica durability unknown; reopen required"))
        } else {
            Ok(())
        }
    }
    fn save(&mut self, next: State) -> Result<()> {
        if let Err(e) = self.store.save_ha(HaSnapshot::Replica, &next) {
            self.frozen = matches!(e, SaveError::After(_));
            return Err(e.into_io());
        }
        self.state = next;
        Ok(())
    }
    /// 调用方核实当前登记、两端现场和节点身份后提交。回执只在目录同步后返回。
    pub fn stage(&mut self, t: &Ticket, baseline: &[u8], candidate: &[u8]) -> Result<Receipt> {
        if t.standby != self.state.node {
            return Err(Error::other("receipt requires the bound standby"));
        }
        self.stage_image(t, baseline, candidate)?;
        Ok(Receipt {
            ticket: t.clone(),
            node: self.state.node.clone(),
        })
    }
    /// 当前主机保存同一份正文，不生成备机回执。
    pub(super) fn stage_image(
        &mut self,
        t: &Ticket,
        baseline: &[u8],
        candidate: &[u8],
    ) -> Result<()> {
        self.ready()?;
        self.state.check_ticket(t)?;
        if t.base != self.state.base.id || baseline != self.state.base.text.as_bytes() {
            return Err(Error::other("replica baseline mismatch"));
        }
        if let Some(s) = &self.state.staged {
            if s.ticket != *t || s.candidate.text.as_bytes() != candidate {
                return Err(Error::other("another ticket is already staged"));
            }
        } else {
            if t.candidate.version <= self.state.high_water || t.origin.term < self.state.term {
                return Err(Error::other("stale replica ticket"));
            }
            let image = Image::new(t.candidate, candidate)?;
            let candidate = ConfigImage::decode(candidate)?;
            candidate.validate_members(&self.state.node, &self.state.peer)?;
            let base = ConfigImage::decode(baseline)?;
            if base.wan != candidate.wan
                && (!candidate.config.contains_key("wan")
                    || base.resolve_wan(
                        &candidate.config,
                        true,
                        &[&self.state.node, &self.state.peer],
                    )? != candidate.wan)
            {
                return Err(Error::other("WAN image differs from submitted intent"));
            }
            // 原始正文可能带有历史字段，只有改变受管集合时才接受可由显式补丁推导的授权。
            if base.protocols != candidate.protocols
                && (!candidate.config.contains_key("protocols")
                    || base.resolve_protocols(
                        &candidate.config,
                        true,
                        &[&self.state.node, &self.state.peer],
                    )? != candidate.protocols)
            {
                return Err(Error::other("OSPF image differs from submitted intent"));
            }
            if base.bgp != candidate.bgp
                && (!candidate.config.contains_key("protocols")
                    || base.resolve_bgp(
                        &candidate.config,
                        true,
                        &[&self.state.node, &self.state.peer],
                    )? != candidate.bgp)
            {
                return Err(Error::other("BGP image differs from submitted intent"));
            }
            let mut next = self.state.clone();
            next.term = t.origin.term;
            next.high_water = t.candidate.version;
            next.staged = Some(Staged {
                ticket: t.clone(),
                candidate: image,
            });
            self.save(next)?;
        }
        Ok(())
    }
    /// 调用者须已核实权威终态并结束引用旧正文的本机恢复。仅匹配的候选可转正或清理。
    pub fn finish(&mut self, r: &Record) -> Result<()> {
        self.ready()?;
        self.state.check_ticket(&r.ticket)?;
        if !matches!(
            r.phase,
            Phase::Confirmed | Phase::Expired | Phase::Cancelled
        ) {
            return Err(Error::other("terminal decision required"));
        }
        let t = &r.ticket;
        if t.candidate.version < self.state.high_water {
            return Ok(());
        }
        let mut next = self.state.clone();
        match next.staged.take() {
            Some(s) if s.ticket == *t => {
                if r.phase == Phase::Confirmed {
                    next.base = s.candidate;
                }
            }
            Some(_) => return Err(Error::other("cleanup ticket mismatch")),
            None if t.candidate.version == next.high_water
                && (r.phase != Phase::Confirmed || next.base.id == t.candidate) =>
            {
                return Ok(());
            }
            None if r.phase != Phase::Confirmed
                && next.base.id == t.base
                && t.origin.term >= next.term => {}
            None => return Err(Error::other("missing staged candidate")),
        }
        next.term = t.origin.term;
        next.high_water = t.candidate.version;
        self.save(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ha::authority::Role, transaction::Config};
    use std::fs;

    #[test]
    fn stale_cleanup() {
        let dir = std::env::temp_dir().join(format!("routeros-replica-{}", std::process::id()));
        let base = ConfigImage::encode(&Config::new(), &[]).unwrap();
        let candidate =
            ConfigImage::encode(&serde_json::from_str(r#"{"n":2}"#).unwrap(), &[]).unwrap();
        let first = Ticket {
            origin: Role {
                cluster: "lab".into(),
                owner: Some("A".into()),
                term: 1,
            },
            standby: "B".into(),
            request: "first".into(),
            base: ImageRef {
                version: 41,
                digest: digest(&base),
            },
            candidate: ImageRef {
                version: 42,
                digest: digest(&candidate),
            },
            seconds: 10,
            deadline_ms: 12000,
        };
        let mut second = first.clone();
        second.request = "second".into();
        second.candidate.version = 43;
        let mut r = Replica::create(
            Store::open(&dir).unwrap(),
            "lab",
            "B",
            "A",
            first.base,
            &base,
            41,
        )
        .unwrap();
        assert!(r.stage(&first, &base, &base).is_err());
        assert_eq!(r.stage(&first, &base, &candidate).unwrap().ticket, first);
        assert_eq!(r.stage(&first, &base, &candidate).unwrap().ticket, first);
        assert!(r.stage(&second, &base, &candidate).is_err());
        let cancelled = Record {
            ticket: first.clone(),
            phase: Phase::Cancelled,
        };
        r.finish(&cancelled).unwrap();
        r.stage(&second, &base, &candidate).unwrap();
        assert!(r.stage(&first, &base, &candidate).is_err());
        r.finish(&cancelled).unwrap();
        drop(r);
        let mut r = Replica::open(Store::open_existing(&dir).unwrap(), "lab", "B", "A").unwrap();
        assert_eq!(r.image(second.candidate).unwrap(), candidate);
        r.finish(&Record {
            ticket: second.clone(),
            phase: Phase::Confirmed,
        })
        .unwrap();
        assert_eq!(r.image(second.candidate).unwrap(), candidate);
        drop(r);
        fs::remove_dir_all(dir).unwrap();
    }
}
