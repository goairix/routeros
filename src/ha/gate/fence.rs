//! 仲裁端持有两个路由节点的 veth 对端；核验物理隔离后才提交角色决定。
use super::{ForwardGate, Namespace};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Error, Result},
    os::unix::{fs::MetadataExt, net::UnixDatagram},
    path::Path,
};

/// 持久隔离证据绑定两端命名空间及 veth 身份，名称复用不能证明旧主已经下线。
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(in crate::ha) struct TopologyId {
    boot: String,
    fence_ns: u64,
    node_ns: [u64; 2],
    ports: [Vec<Port>; 2],
}
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
struct Port {
    name: String,
    index: u64,
    mac: String,
    peer_index: u64,
    peer_mac: String,
}

/// 隔离控制器只修改专属命名空间中的 veth 对端，两台节点中所有业务设备均须被覆盖。
pub(in crate::ha) struct Fencer {
    ns: Namespace,
    nodes: [Namespace; 2],
    ports: [Vec<String>; 2],
    _writer: UnixDatagram,
}

impl Fencer {
    pub(in crate::ha) fn open(
        name: &str,
        nodes: [&str; 2],
        ports: [Vec<String>; 2],
    ) -> Result<Self> {
        let ns = Namespace::open(name)?;
        let nodes = [Namespace::open(nodes[0])?, Namespace::open(nodes[1])?];
        if ns.same(&nodes[0].fd)? || ns.same(&nodes[1].fd)? || nodes[0].same(&nodes[1].fd)? {
            return Err(Error::other(
                "fencer and routers require distinct namespaces",
            ));
        }
        let writer = ns.lock(b"routeros.ha.fencer.writer")?;
        Ok(Self {
            ns,
            nodes,
            ports,
            _writer: writer,
        })
    }
    fn links(ns: &Namespace) -> Result<Vec<Value>> {
        ns.json("ip", &["-j", "-d", "link", "show"])?
            .as_array()
            .cloned()
            .ok_or_else(|| Error::other("invalid link inventory"))
    }
    fn peer_nsid(ns: &Namespace, peer: &Namespace) -> Result<u64> {
        if !peer.same(&File::open(Path::new("/var/run/netns").join(&peer.name))?)? {
            return Err(Error::other("namespace binding changed"));
        }
        ns.json("ip", &["-j", "netns", "list-id"])?
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["name"] == peer.name))
            .and_then(|row| row["nsid"].as_u64())
            .ok_or_else(|| Error::other("cannot verify peer namespace ID"))
    }
    fn inventory(&self, node: usize, links: &[Value]) -> Result<Vec<Port>> {
        let ns = &self.nodes[node];
        let peer_links = Self::links(ns)?;
        let remote = Self::peer_nsid(&self.ns, ns)?;
        let local = Self::peer_nsid(ns, &self.ns)?;
        let mut ports = Vec::new();
        let mut covered = BTreeSet::new();
        let qdiscs = ns.json("tc", &["-j", "qdisc", "show"])?;
        for name in &self.ports[node] {
            let p = links
                .iter()
                .find(|p| p["ifname"] == *name)
                .ok_or_else(|| Error::other(format!("missing fence port {name}")))?;
            let num = |p: &Value, k: &str| {
                p[k].as_u64()
                    .ok_or_else(|| Error::other("invalid interface index"))
            };
            let index = num(p, "ifindex")?;
            let peer_index = num(p, "link_index")?;
            let q = peer_links
                .iter()
                .find(|q| {
                    q["ifindex"] == peer_index
                        && q["link_index"] == index
                        && q["link_netnsid"] == local
                })
                .ok_or_else(|| Error::other("unverified veth peer"))?;
            if p["link_netnsid"] != remote
                || p["linkinfo"]["info_kind"] != "veth"
                || q["linkinfo"]["info_kind"] != "veth"
                || !covered.insert(peer_index)
            {
                return Err(Error::other("fence port is not an exclusive veth peer"));
            }
            if q.get("xdp").is_some()
                || q.get("master").is_some()
                || qdiscs
                    .as_array()
                    .ok_or_else(|| Error::other("invalid qdisc inventory"))?
                    .iter()
                    .any(|d| d["dev"] == q["ifname"] && d["kind"] != "noqueue")
            {
                return Err(Error::other(
                    "unsupported forwarding fast path on lab router",
                ));
            }
            let mac = |p: &Value| {
                p["address"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::other("missing veth MAC"))
            };
            ports.push(Port {
                name: name.clone(),
                index,
                peer_index,
                mac: mac(p)?,
                peer_mac: mac(q)?,
            });
        }
        for q in &peer_links {
            if q["link_type"] == "loopback"
                || q["ifindex"].as_u64().is_some_and(|i| covered.contains(&i))
            {
                continue;
            }
            // Linux 会自动创建未启用的 fallback 隧道。额外 veth 即使当前 DOWN 也必须列入隔离范围。
            if !is_up(q)?
                && matches!(
                    (q["ifname"].as_str(), q["linkinfo"]["info_kind"].as_str()),
                    (Some("tunl0"), Some("ipip"))
                        | (Some("gre0"), Some("gre"))
                        | (Some("gretap0"), Some("gretap"))
                        | (Some("erspan0"), Some("erspan"))
                        | (Some("ip_vti0"), Some("vti"))
                        | (Some("ip6_vti0"), Some("vti6"))
                        | (Some("sit0"), Some("sit"))
                        | (Some("ip6tnl0"), Some("ip6tnl"))
                        | (Some("ip6gre0"), Some("ip6gre"))
                )
            {
                continue;
            }
            return Err(Error::other(format!(
                "uncovered router interface {}",
                q["ifname"]
            )));
        }
        Ok(ports)
    }
    pub(in crate::ha) fn inspect(&self) -> Result<TopologyId> {
        let links = Self::links(&self.ns)?;
        Ok(TopologyId {
            boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .into(),
            fence_ns: self.ns.fd.metadata()?.ino(),
            node_ns: [
                self.nodes[0].fd.metadata()?.ino(),
                self.nodes[1].fd.metadata()?.ino(),
            ],
            ports: [self.inventory(0, &links)?, self.inventory(1, &links)?],
        })
    }
    /// 只有原端口身份和全部行政 UP 标志吻合，才保留运行中主机的转发现场。
    pub(in crate::ha) fn online(&self, node: usize, id: &TopologyId) -> Result<bool> {
        let links = Self::links(&self.ns)?;
        for port in &id.ports[node] {
            let row = links
                .iter()
                .find(|p| p["ifname"] == port.name && p["ifindex"] == port.index)
                .ok_or_else(|| Error::other("missing witnessed port"))?;
            if !is_up(row)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    /// 回读行政 UP 标记，并再验两端身份及全量覆盖。半途失败不得用于换任。
    fn ports(&self, node: usize, up: bool, identity: &TopologyId) -> Result<()> {
        if self.inspect()? != *identity {
            return Err(Error::other("fencing topology changed"));
        }
        for p in &identity.ports[node] {
            self.ns.run(
                "ip",
                &[
                    "link",
                    "set",
                    "dev",
                    &p.name,
                    if up { "up" } else { "down" },
                ],
                None,
            )?;
        }
        let links = Self::links(&self.ns)?;
        for p in &identity.ports[node] {
            let row = links
                .iter()
                .find(|r| r["ifindex"] == p.index && r["ifname"] == p.name)
                .ok_or_else(|| Error::other("fenced port disappeared"))?;
            if is_up(row)? != up {
                return Err(Error::other("fence port state not acknowledged"));
            }
        }
        if self.inspect()? != *identity {
            return Err(Error::other("veth changed during fencing"));
        }
        Ok(())
    }
    /// 所有业务端口已关闭且回读一致后，才可提交新任期。
    pub(in crate::ha) fn fence(&self, node: usize, id: &TopologyId) -> Result<()> {
        self.ports(node, false, id)
    }
    /// 先隔离外侧端口，再独占节点门禁并撤销旧任期的转发许可。
    pub(in crate::ha) fn park(&self, node: usize, id: &TopologyId) -> Result<ForwardGate> {
        self.fence(node, id)?;
        let gate = ForwardGate::in_namespace(
            Namespace {
                name: self.nodes[node].name.clone(),
                fd: self.nodes[node].fd.try_clone()?,
            },
            true,
        )?;
        let (peers, _) = gate.session_state()?;
        if !peers.is_empty() {
            gate.sessions(&peers, crate::ha::node::SessionMode::Blocked)?;
            // 端口重新接通后仍封锁本机 BGP。节点先在 bgpd 中硬复位再放行。
        }
        gate.role(None)?;
        Ok(gate)
    }
    /// forwarding 关闭时仍会应答 ARP/NDP，重接原主前从其实际网络命名空间读取地址。
    pub(in crate::ha) fn check_standby_addresses(
        &self,
        node: usize,
        vips: &BTreeSet<std::net::IpAddr>,
    ) -> Result<()> {
        if vips.is_empty() {
            return Ok(());
        }
        let links = self.nodes[node].json("ip", &["-j", "address", "show"])?;
        for link in links
            .as_array()
            .ok_or_else(|| Error::other("invalid link snapshot"))?
        {
            for a in link["addr_info"]
                .as_array()
                .ok_or_else(|| Error::other("invalid address snapshot"))?
            {
                let ip = a["local"]
                    .as_str()
                    .ok_or_else(|| Error::other("unknown local IP"))?
                    .parse()
                    .map_err(Error::other)?;
                if vips.contains(&ip) {
                    return Err(Error::other(format!(
                        "standby still holds virtual address {ip}; ports remain fenced"
                    )));
                }
            }
        }
        Ok(())
    }
    /// 在持锁且本地转发关闭时恢复业务接线；任一端口重接失败则重新隔离。
    pub(in crate::ha) fn reconnect(
        &self,
        node: usize,
        id: &TopologyId,
        gate: &ForwardGate,
        term: Option<u64>,
    ) -> Result<()> {
        gate.role(term)?;
        if let Err(e) = self.ports(node, true, id) {
            self.fence(node, id)?;
            return Err(e);
        }
        Ok(())
    }
}

fn is_up(link: &Value) -> Result<bool> {
    Ok(link["flags"]
        .as_array()
        .ok_or_else(|| Error::other("invalid administrative flags"))?
        .iter()
        .any(|f| f == "UP"))
}
