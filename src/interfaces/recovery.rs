//! 本机接口地址的持久回执和逐项恢复；调用者负责同一网络上下文的写锁。
use super::address::{Address, Prefix};
use crate::iproute2::{ip, rows};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io::{Error, Result},
    net::IpAddr,
    thread,
    time::{Duration, Instant},
};

/// 回执只对相同网络上下文、接口索引与链路地址有效。
#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installed {
    pub address: Address,
    pub ifindex: u32,
    pub mac: String,
}
/// 由外层路由记录绑定 boot/netns；HA 各节点独立持久化这份证据。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Records {
    pub owned: Vec<Installed>,
    pub journal: Option<Journal>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// 与配置版本绑定的完整目标及有序变更，是进程重启后的补偿依据。
pub struct Journal {
    pub version: u64,
    pub desired: Vec<Installed>,
    pub changes: Vec<Change>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// 单个接口地址操作，conflict 保留无法安全继续时的原因。
pub struct Change {
    pub item: Installed,
    pub add: bool,
    pub step: Step,
    pub conflict: Option<String>,
}
/// Writing / Undoing 表示已落盘意图但尚无内核写入回执。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Step {
    /// 仅准备完成，尚未尝试写入。
    Planned,
    /// 已发布写入意图。
    Writing,
    /// 内核已应答，地址可用性另外回读。
    Applied,
    /// 已发布反向写入意图。
    Undoing,
    /// 已完成反向写入或核实现场已经恢复。
    Restored,
}

fn identity(links: &[Value], a: &Address) -> Result<Installed> {
    let link = links
        .iter()
        .find(|l| l["ifname"] == a.dev)
        .ok_or_else(|| Error::other(format!("interface {} missing", a.dev)))?;
    Ok(Installed {
        address: a.clone(),
        ifindex: link["ifindex"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or_else(|| Error::other("missing interface index"))?,
        mac: link["address"]
            .as_str()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::other("missing interface identity"))?
            .into(),
    })
}
fn info(link: &Value) -> Result<&Vec<Value>> {
    link["addr_info"]
        .as_array()
        .ok_or_else(|| Error::other("incomplete address inventory"))
}
fn local(row: &Value) -> Result<IpAddr> {
    row["local"]
        .as_str()
        .ok_or_else(|| Error::other("missing local IP"))?
        .parse()
        .map_err(Error::other)
}
/// 对比精确前缀、永久属性、标签和接口身份；DAD 状态单独交给可用性检查。
fn inspect<'a>(links: &'a [Value], i: &Installed) -> Result<Option<&'a Value>> {
    let a = &i.address;
    if identity(links, a)? != *i {
        return Err(Error::other(format!(
            "interface identity changed: {}",
            a.dev
        )));
    }
    let mut found = None;
    for link in links {
        for row in info(link)? {
            if local(row)? != a.cidr.ip {
                continue;
            }
            if found.is_some()
                || link["ifname"] != a.dev
                || row["prefixlen"] != a.cidr.len
                || row["valid_life_time"] != u32::MAX
                || row["preferred_life_time"] != u32::MAX
                || row.get("label").is_some_and(|v| v != &a.dev)
                || row["scope"]
                    != match a.cidr.ip {
                        ip if ip.is_loopback() => "host",
                        IpAddr::V6(ip) if ip.is_unicast_link_local() => "link",
                        _ => "global",
                    }
                || !row.as_object().is_some_and(|o| {
                    o.keys().all(|k| {
                        matches!(
                            k.as_str(),
                            "family"
                                | "local"
                                | "prefixlen"
                                | "scope"
                                | "label"
                                | "valid_life_time"
                                | "preferred_life_time"
                                | "secondary"
                                | "tentative"
                                | "dadfailed"
                        )
                    })
                })
            {
                return Err(Error::other(format!(
                    "address conflict: {} {} observed {row}",
                    a.dev, a.cidr
                )));
            }
            found = Some(row);
        }
    }
    Ok(found)
}
fn expect(i: &Installed, present: bool, ready: bool) -> Result<()> {
    let links = super::show(None)?;
    let row = inspect(&links, i)?;
    if row.is_some() != present
        || ready && row.is_some_and(|r| r["tentative"] == true || r["dadfailed"] == true)
    {
        return Err(Error::other(format!(
            "address conflict: {} {} expected present={present} ready={ready}, observed {row:?}",
            i.address.dev, i.address.cidr
        )));
    }
    Ok(())
}
/// 计算内核自动生成的直连前缀，/0 及主机前缀也使用同一规则。
fn network(p: Prefix) -> IpAddr {
    match p.ip {
        IpAddr::V4(v) => IpAddr::V4(
            (u32::from(v) & u32::MAX.checked_shl(32 - u32::from(p.len)).unwrap_or(0)).into(),
        ),
        IpAddr::V6(v) => IpAddr::V6(
            (u128::from(v) & u128::MAX.checked_shl(128 - u32::from(p.len)).unwrap_or(0)).into(),
        ),
    }
}
fn in_prefix(ip: IpAddr, p: Prefix) -> bool {
    ip.is_ipv4() == p.ip.is_ipv4() && network(Prefix { ip, len: p.len }) == network(p)
}
/// 安装前保护已有本地路由，安装后回读主机路由与直连前缀。
fn check_kernel_routes(a: &Address, installed: bool) -> Result<()> {
    let p = a.cidr;
    let family = if p.ip.is_ipv4() { "-4" } else { "-6" };
    let local = rows(&[
        "-j",
        family,
        "route",
        "show",
        "table",
        "local",
        "exact",
        &p.ip.to_string(),
    ])?;
    let host = local
        .iter()
        .any(|r| r["type"] == "local" && r["protocol"] == "kernel" && r["dev"] == a.dev);
    if installed && !host || !installed && !local.is_empty() {
        return Err(Error::other(format!(
            "local host route conflict for {}: {}",
            p.ip,
            Value::Array(local)
        )));
    }
    if p.len == if p.ip.is_ipv4() { 32 } else { 128 } {
        return Ok(());
    }
    let dst = format!("{}/{}", network(p), p.len);
    let mut found = false;
    for r in rows(&[
        "-j",
        family,
        "route",
        "show",
        "table",
        if p.ip.is_loopback() && p.ip.is_ipv4() {
            "local"
        } else {
            "main"
        },
        "exact",
        &dst,
    ])? {
        if r["protocol"] == "kernel" && r["dev"] == a.dev && r.get("gateway").is_none() {
            found = true;
        } else if !installed {
            return Err(Error::other(format!(
                "connected prefix conflict {dst}: {r}"
            )));
        }
    }
    if installed && !found {
        return Err(Error::other(format!(
            "connected route missing for {} on {}",
            a.cidr, a.dev
        )));
    }
    Ok(())
}
/// Linux 删除 IPv4 主地址可能一并清理从地址、出口路由或显式源地址路由。
fn safe_removal(
    links: &[Value],
    i: &Installed,
    ignore: &[crate::routes::Route],
    removing_ips: &BTreeSet<IpAddr>,
) -> Result<()> {
    let a = &i.address;
    let p = a.cidr;
    let link = links
        .iter()
        .find(|l| l["ifname"] == a.dev)
        .ok_or_else(|| Error::other("interface missing"))?;
    let row = inspect(links, i)?.ok_or_else(|| Error::other("owned address missing"))?;
    let mut last = p.ip.is_ipv4();
    let mut same_prefix_remains = false;
    for other in info(link)? {
        let other_ip = local(other)?;
        if other_ip == p.ip || removing_ips.contains(&other_ip) {
            continue;
        }
        same_prefix_remains |= other["prefixlen"] == p.len && in_prefix(other_ip, p);
        if other_ip.is_ipv4() {
            last = false;
        }
        if p.ip.is_ipv4()
            && row["secondary"] != true
            && other["prefixlen"] == p.len
            && in_prefix(other_ip, p)
        {
            return Err(Error::other(format!(
                "removing {} could also remove {other_ip}",
                p.ip
            )));
        }
    }
    let addr = p.ip.to_string();
    let prefix = format!("{}/{}", network(p), p.len);
    let broadcast = match network(p) {
        IpAddr::V4(net) if p.len < 31 => Some(
            std::net::Ipv4Addr::from(
                u32::from(net) | u32::MAX.checked_shr(u32::from(p.len)).unwrap_or(0),
            )
            .to_string(),
        ),
        _ => None,
    };
    for r in rows(&[
        "-j",
        if p.ip.is_ipv4() { "-4" } else { "-6" },
        "route",
        "show",
        "table",
        "all",
    ])? {
        // 预检按实际撤销次序模拟；先前已安全撤掉的地址会同时带走自己的内核源路由。
        if r["protocol"] == "kernel"
            && r["dev"] == a.dev
            && (r["prefsrc"]
                .as_str()
                .and_then(|v| v.parse::<IpAddr>().ok())
                .is_some_and(|ip| removing_ips.contains(&ip))
                || r["table"] == "local"
                    && r["type"] == "local"
                    && r["dst"]
                        .as_str()
                        .and_then(|v| v.parse::<IpAddr>().ok())
                        .is_some_and(|ip| removing_ips.contains(&ip)))
        {
            continue;
        }
        // proto kernel 本身不能证明归属；人工路由也可使用该值。
        let automatic = if r["table"] == "local" {
            r["type"] == "local" && r["dst"] == addr
                || r["type"] == "broadcast"
                    && r["prefsrc"] == addr
                    && broadcast.as_deref() == r["dst"].as_str()
        } else {
            r.get("table").is_none()
                && r["dst"] == prefix
                && r.get("gateway").is_none()
                && (p.ip.is_ipv6() && r["metric"] == 256
                    || p.ip.is_ipv4() && r["prefsrc"] == addr && r.get("metric").is_none())
        };
        if automatic && r["protocol"] == "kernel" && r["dev"] == a.dev {
            continue;
        }
        let via = r["gateway"].as_str().and_then(|v| v.parse().ok());
        let dependent = r["prefsrc"] == addr
            || r["dev"] == a.dev
                && (last || !same_prefix_remains && via.is_some_and(|v| in_prefix(v, p)))
            || (last || p.ip.is_ipv4())
                && (r.get("nhid").is_some()
                    || r["nexthops"]
                        .as_array()
                        .is_some_and(|h| h.iter().any(|v| v["dev"] == a.dev)));
        if dependent
            && !ignore
                .iter()
                .any(|rt| crate::routes::linux::matches(&r, rt))
        {
            return Err(Error::other(format!(
                "removing {} could affect route {r}",
                p.ip
            )));
        }
    }
    Ok(())
}
impl Records {
    /// 只接受与已确认集合及目标精确对应的增删日志，损坏的回执不能触发清理。
    pub fn validate(&self) -> Result<()> {
        fn set(items: &[Installed]) -> Result<BTreeSet<&Installed>> {
            let mut ips = BTreeSet::new();
            for i in items {
                super::address::validate_device(&i.address.dev)?;
                if i.ifindex == 0 || i.mac.is_empty() || !ips.insert(i.address.cidr.ip) {
                    return Err(Error::other("invalid address receipt"));
                }
            }
            Ok(items.iter().collect())
        }
        let old = set(&self.owned)?;
        if let Some(j) = &self.journal {
            let new = set(&j.desired)?;
            let mut delta: BTreeSet<_> = new
                .difference(&old)
                .map(|i| (true, *i))
                .chain(old.difference(&new).map(|i| (false, *i)))
                .collect();
            for c in &j.changes {
                if !delta.remove(&(c.add, &c.item)) {
                    return Err(Error::other("invalid address journal change"));
                }
            }
            if !delta.is_empty() {
                return Err(Error::other("incomplete address journal"));
            }
        }
        Ok(())
    }
    /// 角色变化后，新目标和旧操作都要求地址缺席时可直接收回删除回执。
    /// 这避免备机在补偿期间短暂装回只属于主机的 VIP。
    pub(crate) fn retain_needed_restores(&mut self, want: &[Address]) -> Result<bool> {
        let Some(j) = self.journal.as_mut() else {
            return Ok(false);
        };
        let mut retired = BTreeSet::new();
        for c in &j.changes {
            if !c.add && !want.contains(&c.item.address) && expect(&c.item, false, false).is_ok() {
                retired.insert(c.item.clone());
            }
        }
        if retired.is_empty() {
            return Ok(false);
        }
        self.owned.retain(|i| !retired.contains(i));
        j.changes.retain(|c| !retired.contains(&c.item));
        self.validate()?;
        Ok(true)
    }
    /// 所有权必须来自已确认回执；不采纳相同值的现场地址。
    pub fn prepare(
        &self,
        version: u64,
        want: &[Address],
        removing_routes: &[crate::routes::Route],
    ) -> Result<Journal> {
        if self.journal.is_some() {
            return Err(Error::other("address transaction pending"));
        }
        self.validate()?;
        let links = super::show(None)?;
        let mut desired = Vec::new();
        let mut changes = Vec::new();
        for a in want {
            let item = identity(&links, a)?;
            if !self.owned.contains(&item) {
                if inspect(&links, &item)?.is_some() {
                    return Err(Error::other(format!(
                        "address conflict: {} already on {}",
                        a.cidr, a.dev
                    )));
                }
                check_kernel_routes(a, false)?;
                changes.push(Change {
                    item: item.clone(),
                    add: true,
                    step: Step::Planned,
                    conflict: None,
                });
            }
            desired.push(item);
        }
        // 同一子网需要先撤从地址，再撤主地址。现场复核时不再忽略任何待删项。
        let mut removing = Vec::new();
        let mut removing_ips = BTreeSet::new();
        for i in &self.owned {
            expect(i, true, true)?;
            if !desired.contains(i) {
                let secondary = inspect(&links, i)?.is_some_and(|r| r["secondary"] == true);
                removing.push((!secondary, i));
            }
        }
        removing.sort_by_key(|(primary, _)| *primary);
        for (_, i) in removing {
            safe_removal(&links, i, removing_routes, &removing_ips)?;
            removing_ips.insert(i.address.cidr.ip);
            changes.push(Change {
                item: i.clone(),
                add: false,
                step: Step::Planned,
                conflict: None,
            });
        }
        Ok(Journal {
            version,
            desired,
            changes,
        })
    }
}
impl Journal {
    /// 预判地址安装后产生的直连路由键，避免写入第一步后才发现同批路由冲突。
    pub fn check_routes(&self, want: &[crate::routes::Route]) -> Result<()> {
        for c in self.changes.iter().filter(|c| c.add) {
            let p = c.item.address.cidr;
            if p.len == if p.ip.is_ipv4() { 32 } else { 128 } {
                continue;
            }
            let prefix = format!("{}/{}", network(p), p.len);
            if want.iter().any(|r| {
                r.destination == prefix && r.metric == if p.ip.is_ipv4() { 0 } else { 256 }
            }) {
                return Err(Error::other(format!(
                    "static route conflicts with connected prefix {prefix}"
                )));
            }
        }
        Ok(())
    }
    /// 写入前保存意图、写入后保存成功回执。磁盘故障由外层 Result 终止进程。
    pub fn run(
        &mut self,
        additions: bool,
        undo: bool,
        mut save: impl FnMut(&Self) -> Result<()>,
        mut permit: impl FnMut() -> Result<()>,
    ) -> Result<Result<()>> {
        let mut failure = None;
        let count = self.changes.len();
        for n in 0..count {
            let idx = if undo { count - 1 - n } else { n };
            let c = self.changes[idx].clone();
            if c.add != additions {
                continue;
            }
            let add = c.add != undo;
            let dest = if undo { Step::Restored } else { Step::Applied };
            let action = (|| -> Result<bool> {
                if c.step == dest {
                    expect(&c.item, add, false)?;
                    return Ok(false);
                }
                // 管理员已撤下冲突的候选时，空位足以证明撤销完成。
                if undo && !add && inspect(&super::show(None)?, &c.item)?.is_none() {
                    return Ok(false);
                }
                if undo
                    && c.step == Step::Undoing
                    && add
                    && inspect(&super::show(None)?, &c.item)?.is_some()
                {
                    return Err(Error::other(
                        "cannot prove acknowledgement of restored address",
                    ));
                }
                if undo
                    && (matches!(c.step, Step::Planned | Step::Writing)
                        || c.step == Step::Undoing && !add)
                {
                    // 未取得回执时只承认恢复前的现场；不能把同值外部项当作本次写入。
                    expect(&c.item, add, add)?;
                    return Ok(false);
                }
                if !undo && !matches!(c.step, Step::Planned | Step::Writing)
                    || undo && !matches!(c.step, Step::Applied | Step::Undoing)
                {
                    return Err(Error::other("inconsistent address recovery step"));
                }
                expect(&c.item, !add, false)?;
                if add {
                    check_kernel_routes(&c.item.address, false)?
                } else {
                    safe_removal(&super::show(None)?, &c.item, &[], &BTreeSet::new())?
                }
                permit()?;
                Ok(true)
            })();
            let result = match action {
                Ok(true) => {
                    self.changes[idx].step = if undo { Step::Undoing } else { Step::Writing };
                    save(self)?;
                    permit().and_then(|()| {
                        ip(&[
                            "address",
                            if add { "add" } else { "del" },
                            &c.item.address.cidr.to_string(),
                            "dev",
                            &c.item.address.dev,
                        ])
                        .map(|_| ())
                    })
                }
                Ok(false) => Ok(()),
                Err(e) => Err(e),
            };
            // Applied 先于 DAD 等待持久化，使重复检测失败的地址仍可安全撤销。
            if result.is_ok() {
                self.changes[idx].step = dest;
                save(self)?
            }
            let result = result.and_then(|()| {
                if add {
                    wait_ready(&c.item, &mut permit)
                } else {
                    expect(&c.item, false, false)
                }
            });
            self.changes[idx].conflict = result
                .as_ref()
                .err()
                .map(|e| format!("{} {}: {e}", c.item.address.dev, c.item.address.cidr));
            save(self)?;
            if let Err(e) = result {
                if !undo {
                    return Ok(Err(e));
                }
                failure = Some(e);
            }
        }
        Ok(failure.map_or(Ok(()), Err))
    }
    pub fn verify(&self) -> Result<()> {
        for c in &self.changes {
            if c.step != Step::Applied {
                return Err(Error::other("address transaction incomplete"));
            }
            if !c.add {
                expect(&c.item, false, false)?
            }
        }
        verify(&self.desired)
    }
}
/// DAD 失败和地址未就绪均不能报告生效，等待也受调用方的原始租约约束。
fn wait_ready(i: &Installed, permit: &mut impl FnMut() -> Result<()>) -> Result<()> {
    let start = Instant::now();
    loop {
        let links = super::show(None)?;
        let row =
            inspect(&links, i)?.ok_or_else(|| Error::other("installed address disappeared"))?;
        if row["dadfailed"] == true {
            return Err(Error::other(format!("IPv6 DAD failed: {}", i.address.cidr)));
        }
        if row["tentative"] != true {
            return check_kernel_routes(&i.address, true);
        }
        permit()?;
        if start.elapsed() >= Duration::from_secs(5) {
            return Err(Error::other("IPv6 DAD timeout"));
        }
        thread::sleep(Duration::from_millis(40));
    }
}
/// 发布或确认版本前，从内核重新核对所有地址和直连路径。
pub fn verify(items: &[Installed]) -> Result<()> {
    for i in items {
        expect(i, true, true)?;
        check_kernel_routes(&i.address, true)?
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn corrupt_receipt_cannot_authorize_address_deletion() {
        let item = Installed {
            address: Address {
                dev: "wan0".into(),
                cidr: "192.0.2.3/24".parse().unwrap(),
            },
            ifindex: 4,
            mac: "02:00:00:00:00:01".into(),
        };
        let records = Records {
            owned: vec![],
            journal: Some(Journal {
                version: 1,
                desired: vec![item.clone()],
                changes: vec![Change {
                    item,
                    add: false,
                    step: Step::Applied,
                    conflict: None,
                }],
            }),
        };
        assert!(records.validate().is_err());
    }
}
