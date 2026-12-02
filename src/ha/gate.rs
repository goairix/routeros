//! 隔离实验中的双栈转发门禁。仲裁器控制业务端口对端，节点控制本地 nftables 许可。
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Error, Result, Write},
    os::{
        fd::AsRawFd,
        linux::net::SocketAddrExt,
        unix::{
            fs::MetadataExt,
            net::{SocketAddr, UnixDatagram},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// 文件描述符固定目标命名空间，命令不依赖可被重新绑定的名称。
struct Namespace {
    name: String,
    fd: File,
}
impl Namespace {
    fn open(name: &str) -> Result<Self> {
        if !super::bootstrap::label(name) {
            return Err(Error::other("invalid lab namespace name"));
        }
        let fd = File::open(Path::new("/var/run/netns").join(name))?;
        let ns = Self {
            name: name.into(),
            fd,
        };
        if ns.same(&File::open("/proc/1/ns/net")?)? {
            return Err(Error::other("refusing initial network namespace"));
        }
        Ok(ns)
    }
    fn same(&self, fd: &File) -> Result<bool> {
        let a = self.fd.metadata()?;
        let b = fd.metadata()?;
        Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
    }
    fn lock(&self, name: &[u8]) -> Result<UnixDatagram> {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    self.enter()?;
                    UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(name)?)
                })
                .join()
                .map_err(|_| Error::other("namespace lock thread stopped"))?
        })
    }
    fn enter(&self) -> Result<()> {
        // fd 保持打开，CLONE_NEWNET 要求内核核对命名空间类型。
        if unsafe { libc::setns(self.fd.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }
    fn run(&self, program: &str, args: &[&str], input: Option<&str>) -> Result<Vec<u8>> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if input.is_some() {
            cmd.stdin(Stdio::piped());
        }
        // fork 后只执行 setns 系统调用，父线程保留原管理网络。
        let fd = self.fd.as_raw_fd();
        unsafe {
            cmd.pre_exec(move || {
                if libc::setns(fd, libc::CLONE_NEWNET) == 0 {
                    Ok(())
                } else {
                    Err(Error::last_os_error())
                }
            });
        }
        let mut child = cmd.spawn()?;
        let written = if let Some(data) = input {
            child.stdin.take().unwrap().write_all(data.as_bytes())
        } else {
            Ok(())
        };
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(Error::other(format!(
                "{} in {}: {}",
                program,
                self.name,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        written?;
        Ok(out.stdout)
    }
    fn json(&self, p: &str, args: &[&str]) -> Result<Value> {
        Ok(serde_json::from_slice(&self.run(p, args, None)?)?)
    }
}

/// 专用表只在指定实验节点中创建。forward 链属于隔离控制器，transit 链属于节点。
const TABLE: &str = "inet routeros_ha";
const INIT: &str = "create table inet routeros_ha\nadd chain inet routeros_ha forward { type filter hook forward priority -300; policy drop; }\nadd chain inet routeros_ha transit\n";

/// 每个命名空间只有一个规则写入者。暂停的旧写入者必须退出后才能将该节点重新接线。
pub struct ForwardGate {
    ns: Namespace,
    _lock: UnixDatagram,
}
impl ForwardGate {
    pub fn acquire(name: &str) -> Result<Self> {
        Self::in_namespace(Namespace::open(name)?, false)
    }
    fn in_namespace(ns: Namespace, initialize: bool) -> Result<Self> {
        let lock = ns.lock(b"routeros.ha.gate.writer")?;
        let gate = Self { ns, _lock: lock };
        let rules = gate.rules()?;
        if initialize && !rules.iter().any(|r| r.get("table").is_some()) {
            gate.batch(INIT)?;
        }
        gate.validate()?;
        Ok(gate)
    }
    fn batch(&self, commands: &str) -> Result<()> {
        self.ns.run("nft", &["-f", "-"], Some(commands))?;
        Ok(())
    }
    fn rules(&self) -> Result<Vec<Value>> {
        let v = self.ns.json("nft", &["-j", "list", "ruleset"])?;
        let rows = v["nftables"]
            .as_array()
            .ok_or_else(|| Error::other("invalid nft ruleset"))?;
        // 实验采用专用空命名空间；其他表和 flowtable 不属于此门禁的可验证转发路径。
        if rows.iter().any(|r| {
            r.get("metainfo").is_none()
                && !["table", "chain", "set", "rule"].iter().any(|k| {
                    r.get(*k).is_some_and(|o| {
                        o["family"] == "inet"
                            && (if *k == "table" {
                                &o["name"]
                            } else {
                                &o["table"]
                            }) == "routeros_ha"
                    })
                })
        }) {
            return Err(Error::other("unexpected nftables object in lab namespace"));
        }
        Ok(rows.clone())
    }
    fn validate(&self) -> Result<Vec<Value>> {
        let rows = self.rules()?;
        let chains: Vec<_> = rows.iter().filter_map(|r| r.get("chain")).collect();
        if chains.len() != 2
            || !chains.iter().any(|c| {
                c["name"] == "forward"
                    && c["hook"] == "forward"
                    && c["type"] == "filter"
                    && c["prio"] == -300
                    && c["policy"] == "drop"
            })
            || !chains
                .iter()
                .any(|c| c["name"] == "transit" && c.get("hook").is_none())
        {
            return Err(Error::other("unexpected gate chains"));
        }
        Ok(rows)
    }
    fn rules_for<'a>(rows: &'a [Value], chain: &str) -> Vec<&'a Value> {
        rows.iter()
            .filter_map(|r| r.get("rule"))
            .filter(|r| r["chain"] == chain)
            .collect()
    }
    /// 只撤下放行规则，保留原候选的内核倒计时，便于重开时识别已耗尽的许可。
    pub fn close(&self) -> Result<()> {
        self.batch(&format!("flush chain {TABLE} transit"))?;
        if !Self::rules_for(&self.validate()?, "transit").is_empty() {
            return Err(Error::other("transit gate is not closed"));
        }
        Ok(())
    }
    fn owner(&self, term: u64) -> Result<()> {
        let rows = self.validate()?;
        let rules = Self::rules_for(&rows, "forward");
        if term == 0
            || rules.len() != 1
            || rules[0]["comment"] != format!("term_{term}")
            || rules[0]["expr"] != serde_json::json!([{"jump":{"target":"transit"}}])
        {
            return Err(Error::other("no forwarding grant for this term"));
        }
        Ok(())
    }
    /// 端口隔离且持锁时切换任期；关闭 transit 并回读后才能重新连接业务端口。
    fn role(&self, term: Option<u64>) -> Result<()> {
        self.close()?;
        let mut batch = format!("flush chain {TABLE} forward\n");
        if let Some(n) = term {
            batch.push_str(&format!(
                "add rule {TABLE} forward jump transit comment \"term_{n}\"\n"
            ));
        }
        self.batch(&batch)?;
        if let Some(n) = term {
            self.owner(n)
        } else if Self::rules_for(&self.validate()?, "forward").is_empty() {
            Ok(())
        } else {
            Err(Error::other("standby gate still armed"))
        }
    }
    /// 调用者须先验证本机已经完整应用仲裁确认的版本。
    pub fn confirmed(&self, term: u64) -> Result<()> {
        self.owner(term)?;
        self.batch(&format!(
            "flush chain {TABLE} transit\nadd rule {TABLE} transit accept"
        ))
    }
    /// earliest 是节点计入往返耗时及漂移后得到的最早到期时刻。同一版本只可使用已有元素。
    pub fn candidate(&self, term: u64, version: u64, earliest: Instant) -> Result<()> {
        self.owner(term)?;
        self.close()?;
        let rows = self.validate()?;
        let sets: Vec<_> = rows.iter().filter_map(|r| r.get("set")).collect();
        let name = format!("v{version}");
        let mut batch = String::new();
        let mut existing = false;
        for set in sets {
            let old = set["name"]
                .as_str()
                .and_then(|s| s.strip_prefix('v'))
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| Error::other("unexpected gate set"))?;
            if old > version {
                return Err(Error::other("stale candidate version"));
            }
            if old == version {
                existing = true;
            } else {
                batch.push_str(&format!("delete set {TABLE} v{old}\n"));
            }
        }
        if !existing {
            // JSON ABI 以整秒截断 expires；保留一秒的读回误差及安装时间。预算不足时保持关闭。
            let ttl = earliest
                .saturating_duration_since(Instant::now())
                .as_millis()
                .checked_sub(1100)
                .filter(|ms| *ms > 0)
                .ok_or_else(|| Error::other("insufficient candidate gate budget"))?;
            batch.push_str(&format!("create set {TABLE} {name} {{ type nf_proto; flags timeout; }}\nadd element {TABLE} {name} {{ ipv4 timeout {ttl}ms, ipv6 timeout {ttl}ms }}"));
        }
        if !batch.is_empty() {
            self.batch(&batch)?;
        }
        let rows = self.validate()?;
        let set = rows
            .iter()
            .filter_map(|r| r.get("set"))
            .find(|s| s["name"] == name)
            .ok_or_else(|| Error::other("candidate set missing"))?;
        let elems = set["elem"]
            .as_array()
            .filter(|a| a.len() == 2)
            .ok_or_else(|| Error::other("candidate permit expired"))?;
        for family in ["ipv4", "ipv6"] {
            let seconds = elems
                .iter()
                .map(|v| &v["elem"])
                .find(|e| e["val"] == family)
                .and_then(|e| e["expires"].as_u64())
                .ok_or_else(|| Error::other("missing timed family permit"))?;
            let upper = Duration::from_secs(seconds.saturating_add(1));
            if upper >= earliest.saturating_duration_since(Instant::now()) {
                return Err(Error::other("kernel expiry exceeds safe bound"));
            }
        }
        // 此批只引用已开始倒数的集合。即使在这里暂停，恢复也不能续期。
        self.batch(&format!(
            "add rule {TABLE} transit meta nfproto @{name} accept"
        ))
    }
}

/// 持久隔离证据绑定两端命名空间及 veth 身份，名称复用不能证明旧主已经下线。
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(super) struct TopologyId {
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
pub(super) struct Fencer {
    ns: Namespace,
    nodes: [Namespace; 2],
    ports: [Vec<String>; 2],
    _writer: UnixDatagram,
}

impl Fencer {
    pub(super) fn open(name: &str, nodes: [&str; 2], ports: [Vec<String>; 2]) -> Result<Self> {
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
    pub(super) fn inspect(&self) -> Result<TopologyId> {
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
    pub(super) fn fence(&self, node: usize, id: &TopologyId) -> Result<()> {
        self.ports(node, false, id)
    }
    pub(super) fn park(&self, node: usize, id: &TopologyId) -> Result<ForwardGate> {
        self.fence(node, id)?;
        let gate = ForwardGate::in_namespace(
            Namespace {
                name: self.nodes[node].name.clone(),
                fd: self.nodes[node].fd.try_clone()?,
            },
            true,
        )?;
        if !gate.ns.same(&self.nodes[node].fd)? {
            return Err(Error::other("router namespace changed"));
        }
        gate.role(None)?;
        Ok(gate)
    }
    pub(super) fn reconnect(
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
