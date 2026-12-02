//! 隔离实验中的双栈转发门禁。仲裁器控制业务端口对端，节点控制本地 nftables 许可。
mod bgp;
mod fence;
mod wan;
pub(super) use fence::{Fencer, TopologyId};
use serde_json::Value;
use std::{
    fs::File,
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
        let mut cmd = Command::new("/usr/bin/timeout");
        cmd.args(["-k", "1", "3", program])
            .args(args)
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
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
                "{} in {} ({}): {}",
                program,
                self.name,
                out.status,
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
    /// 获取已由隔离控制器初始化的命名空间写锁，进程退出时释放。
    pub fn acquire(name: &str) -> Result<Self> {
        Self::in_namespace(Namespace::open(name)?, false)
    }
    /// 路由执行线程及其子线程固定在同一个非默认命名空间，Unix 路径套接字仍可访问。
    pub(super) fn enter_router(name: &str) -> Result<()> {
        Namespace::open(name)?.enter()
    }
    /// 门禁与路由写入须属于同一内核现场；命名空间名称被重绑时拒绝继续。
    pub(super) fn local(name: &str, initialize: bool) -> Result<Self> {
        let ns = Namespace::open(name)?;
        if !ns.same(&File::open("/proc/thread-self/ns/net")?)? {
            return Err(Error::other("route and gate namespaces differ"));
        }
        Self::in_namespace(ns, initialize)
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
        let rows = wan::separate(rows)?;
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
        Ok(rows)
    }
    fn validate(&self) -> Result<Vec<Value>> {
        let rows = self.rules()?;
        let chains: Vec<_> = rows.iter().filter_map(|r| r.get("chain")).collect();
        let bgp = chains.iter().any(|c| c["name"] == "bgpauth");
        if bgp {
            for (name, hook) in [("bgpin", "input"), ("bgpout", "output")] {
                if !chains.iter().any(|c| {
                    c["name"] == name
                        && c["type"] == "filter"
                        && c["hook"] == hook
                        && c["prio"] == -300
                        && c["policy"] == "accept"
                }) {
                    return Err(Error::other("invalid BGP filter hook"));
                }
            }
            if !chains
                .iter()
                .any(|c| c["name"] == "bgpauth" && c.get("hook").is_none())
            {
                return Err(Error::other("invalid BGP permission chain"));
            }
        }
        if chains.len() != if bgp { 5 } else { 2 }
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
    pub(super) fn owner(&self, term: u64) -> Result<()> {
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
    /// 取得门禁写锁期间回读本节点所有业务 veth 的载波；旧主外侧被隔离后不能凭缓存独占恢复。
    pub(super) fn connected(&self) -> Result<bool> {
        let v = self.ns.json("ip", &["-d", "-j", "link", "show"])?;
        let links = v
            .as_array()
            .ok_or_else(|| Error::other("invalid router link inventory"))?;
        let mut ports = links
            .iter()
            .filter(|l| l["linkinfo"]["info_kind"] == "veth")
            .peekable();
        Ok(ports.peek().is_some()
            && ports.all(|p| {
                p["flags"]
                    .as_array()
                    .is_some_and(|f| f.iter().any(|x| x == "LOWER_UP"))
            }))
    }
    /// 在本地执行结果对外发布前，核实规则和两族仍有效的许可元素。
    pub(super) fn active(&self, version: Option<u64>) -> Result<bool> {
        let rows = self.validate()?;
        let rules = Self::rules_for(&rows, "transit");
        if rules.len() != 1 {
            return Ok(false);
        }
        let expr = &rules[0]["expr"];
        let Some(v) = version else {
            return Ok(*expr == serde_json::json!([{"accept":null}]));
        };
        let name = format!("v{v}");
        let elements = rows
            .iter()
            .filter_map(|r| r.get("set"))
            .find(|s| s["name"] == name)
            .and_then(|s| s["elem"].as_array());
        let expected = serde_json::json!([{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":format!("@{name}")}},{"accept":null}]);
        Ok(expr == &expected
            && elements.is_some_and(|list| {
                ["ipv4", "ipv6"].iter().all(|family| {
                    list.iter()
                        .any(|e| e["elem"]["val"] == *family && e["elem"]["expires"].is_u64())
                })
            }))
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
        self.prepare(term, version, earliest)?;
        self.allow_candidate(term, version, earliest)
    }
    /// 关闭转发并验证内核到期元素，调用方可在仍然封锁时应用正文。
    pub(super) fn prepare(&self, term: u64, version: u64, earliest: Instant) -> Result<()> {
        self.owner(term)?;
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
        self.close()?;
        if !existing {
            // 留出安装和读回耗时；安全界限由实际元素剩余时间核实。
            let ttl = earliest
                .saturating_duration_since(Instant::now())
                .as_millis()
                .checked_sub(50)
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
            if !elems
                .iter()
                .any(|v| v["elem"]["val"] == family && v["elem"]["expires"].is_u64())
            {
                return Err(Error::other("missing timed family permit"));
            }
        }
        // nft 1.0 的 JSON 会将 expires 截断到秒。文本保留毫秒，即使只剩不到一秒也可核实边界。
        let out = self
            .ns
            .run("nft", &["list", "set", "inet", "routeros_ha", &name], None)?;
        let text = std::str::from_utf8(&out).map_err(Error::other)?;
        let expiries: Vec<_> = text.split_whitespace().collect();
        let mut remaining = expiries
            .windows(2)
            .filter(|w| w[0] == "expires")
            .map(|w| parse_timeout(w[1].trim_end_matches(',')));
        let invalid = || Error::other("cannot verify both kernel timeouts");
        let max = remaining
            .next()
            .ok_or_else(invalid)??
            .max(remaining.next().ok_or_else(invalid)??);
        if remaining.next().is_some()
            || max.saturating_add(Duration::from_millis(1))
                >= earliest.saturating_duration_since(Instant::now())
        {
            return Err(Error::other("kernel expiry exceeds safe bound"));
        }
        Ok(())
    }
    pub(super) fn allow_candidate(&self, term: u64, version: u64, earliest: Instant) -> Result<()> {
        self.owner(term)?;
        if Instant::now() >= earliest {
            return Err(Error::other("candidate expired before release"));
        }
        let name = format!("v{version}");
        // 此批只引用已开始倒数的集合。即使在这里暂停，恢复也不能续期。
        self.batch(&format!(
            "add rule {TABLE} transit meta nfproto @{name} accept"
        ))?;
        if Instant::now() >= earliest {
            self.close()?;
            return Err(Error::other("candidate expired during gate installation"));
        }
        Ok(())
    }
}

/// nft 的文本时长可含连续单位，如 2s35ms；未知单位和溢出均保持关门。
fn parse_timeout(mut s: &str) -> Result<Duration> {
    let mut total = 0u64;
    let invalid = || Error::other("invalid nft expiry duration");
    if s.is_empty() {
        return Err(invalid());
    }
    while !s.is_empty() {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        let value = s[..n].parse::<u64>().map_err(Error::other)?;
        s = &s[n..];
        let (unit, scale) = [
            ("ms", 1),
            ("s", 1000),
            ("m", 60_000),
            ("h", 3_600_000),
            ("d", 86_400_000),
        ]
        .into_iter()
        .find(|(unit, _)| s.starts_with(unit))
        .ok_or_else(invalid)?;
        total = value
            .checked_mul(scale)
            .and_then(|v| v.checked_add(total))
            .ok_or_else(invalid)?;
        s = &s[unit.len()..];
    }
    Ok(Duration::from_millis(total))
}
