//! 多 WAN 配置意图。逻辑线路名在节点间共享，接口、源地址和下一跳由各节点分别声明。
//! 文件提交显式解析此信封，回放旧快照时只能依据独立的受管回执取得写入权。
//! probe 和 health 生成各线路的本地观测，runtime 选择新连接的出口；
//! recovery 持久化写前、写后状态，linux 校验和更新本节点的 nftables 及策略路由。
use crate::{interfaces::address::validate_device, transaction::Config};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::{Error, Result},
    net::IpAddr,
};

/// 普通新连接在健康出口间的分配策略。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// 新连接优先使用首选线路。
    Failover,
    /// 将不同连接分担到可用出口。
    Balance,
}

/// 一条线路上的一个地址族。探测必须同时绑定设备和源地址。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Path {
    pub dev: String,
    pub source: IpAddr,
    pub gateway: IpAddr,
    pub targets: [IpAddr; 3],
}

/// 名字标识集群内同一运营商接线；不同节点的本地接口名可以不同。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Line {
    pub name: String,
    pub ipv4: Option<Path>,
    pub ipv6: Option<Path>,
}

/// 节点本地的企业入口和两条运营商线路，线路名排序决定连接标记的含义。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub name: String,
    pub ingress: Vec<String>,
    pub lines: [Line; 2],
}

/// 单机使用 local 节点，HA 由调用方传入实际两个节点名。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WanConfig {
    pub mode: Mode,
    pub preferred: String,
    pub nodes: Vec<Node>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: u8,
    policy: Option<WanConfig>,
}

/// 只有带 format 的信封才能表达撤销，避免把拼错的文件解释成空配置。
#[derive(Debug, PartialEq)]
pub enum Edit {
    Inherit,
    Clear,
    Replace(WanConfig),
}

fn invalid(message: &str) -> Error {
    Error::other(format!("WAN: {message}"))
}

fn interface(dev: &str) -> Result<()> {
    validate_device(dev)?;
    if !dev
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err(invalid("unsupported interface name"));
    }
    Ok(())
}

impl Path {
    /// 地址均为同族单播，链路本地 IPv6 网关由 dev 限定作用域。
    pub fn validate(&self, ipv4: bool) -> Result<()> {
        interface(&self.dev)?;
        for ip in [self.source, self.gateway].iter().chain(&self.targets) {
            if ip.is_ipv4() != ipv4
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_loopback()
                || matches!(ip, IpAddr::V4(v) if v.is_broadcast())
            {
                return Err(invalid("expected a unicast address of the selected family"));
            }
        }
        if self.targets.iter().collect::<BTreeSet<_>>().len() != 3
            || self.source == self.gateway
            || self.targets.contains(&self.source)
        {
            return Err(invalid("duplicate probe target or local endpoint"));
        }
        Ok(())
    }
}

impl WanConfig {
    /// 在写入版本前核对本机接口和探测源。允许同一事务即将添加的地址。
    pub(crate) fn check_bindings(
        &self,
        member: &str,
        planned: &[crate::interfaces::address::Address],
        owned: Option<&crate::interfaces::recovery::Records>,
    ) -> Result<()> {
        let n = self
            .nodes
            .iter()
            .find(|n| n.name == member)
            .ok_or_else(|| invalid("WAN node binding missing"))?;
        let links = crate::interfaces::show(None)?;
        for dev in &n.ingress {
            if !links.iter().any(|l| l["ifname"].as_str() == Some(dev)) {
                return Err(invalid(&format!("missing WAN ingress {dev}")));
            }
        }
        for path in n.lines.iter().flat_map(|l| [&l.ipv4, &l.ipv6]).flatten() {
            let link = links
                .iter()
                .find(|l| l["ifname"] == path.dev)
                .ok_or_else(|| invalid(&format!("missing WAN interface {}", path.dev)))?;
            let assigned = link["addr_info"].as_array().into_iter().flatten().any(|a| {
                a["local"].as_str().and_then(|s| s.parse::<IpAddr>().ok()) == Some(path.source)
            });
            let previously_owned = owned.is_some_and(|r| {
                r.owned
                    .iter()
                    .any(|i| i.address.dev == path.dev && i.address.cidr.ip == path.source)
            });
            if (!assigned || previously_owned)
                && !planned
                    .iter()
                    .any(|a| a.dev == path.dev && a.cidr.ip == path.source)
            {
                return Err(invalid(&format!(
                    "WAN probe source missing on member {member}: {} on {}",
                    path.source, path.dev
                )));
            }
        }
        Ok(())
    }

    /// 完整替换要求两端声明相同的逻辑线路和地址族，防止切换后解释错出口。
    pub fn validate(&self, members: &[&str]) -> Result<()> {
        let names: BTreeSet<_> = self.nodes.iter().map(|n| n.name.as_str()).collect();
        if self.nodes.len() != members.len()
            || names.len() != members.len()
            || members.is_empty()
            || !members.iter().all(|m| names.contains(m))
        {
            return Err(invalid("node membership differs from deployment"));
        }
        let mut expected = None;
        for node in &self.nodes {
            let ingress: BTreeSet<_> = node.ingress.iter().collect();
            if ingress.is_empty() || ingress.len() != node.ingress.len() {
                return Err(invalid("missing or duplicate enterprise interface"));
            }
            for dev in &node.ingress {
                interface(dev)?;
            }
            let mut shape = BTreeSet::new();
            let mut devices = BTreeSet::new();
            for line in &node.lines {
                if line.name.is_empty()
                    || line.name.len() > 32
                    || !line
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                    || line.ipv4.is_none() && line.ipv6.is_none()
                {
                    return Err(invalid("invalid logical line"));
                }
                shape.insert((&line.name, line.ipv4.is_some(), line.ipv6.is_some()));
                let mut line_devs = BTreeSet::new();
                for (family, path) in [(true, &line.ipv4), (false, &line.ipv6)] {
                    if let Some(p) = path {
                        p.validate(family)?;
                        if ingress.contains(&p.dev) || devices.contains(&p.dev) {
                            return Err(invalid("overlapping ingress or WAN devices"));
                        }
                        line_devs.insert(&p.dev);
                    }
                }
                devices.extend(line_devs);
            }
            if node.lines[0].name == node.lines[1].name
                || !node.lines.iter().any(|l| l.name == self.preferred)
                || expected
                    .replace(shape.clone())
                    .is_some_and(|old| old != shape)
            {
                return Err(invalid("duplicate, missing or inconsistent logical line"));
            }
        }
        Ok(())
    }
}

/// 缺省只表示继承。调用方只能在明确的输入边界调用本函数。
pub fn edit(config: &Config, members: &[&str]) -> Result<Edit> {
    let Some(raw) = config.get("wan") else {
        return Ok(Edit::Inherit);
    };
    let env: Envelope = serde_json::from_str(raw.get()).map_err(|e| invalid(&e.to_string()))?;
    if env.format != 1 {
        return Err(invalid("unsupported format"));
    }
    match env.policy {
        Some(p) => {
            p.validate(members)?;
            Ok(Edit::Replace(p))
        }
        None => Ok(Edit::Clear),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wan_model_membership_paths_and_edits() {
        let path = json!({"dev":"eth1","source":"192.0.2.1","gateway":"192.0.2.2",
            "targets":["198.51.100.1","198.51.100.2","198.51.100.3"]});
        let mut other = path.clone();
        other["dev"] = json!("eth2");
        let v6 = json!({"dev":"eth1","source":"2001:db8::1","gateway":"fe80::1",
            "targets":["2001:db8::3","2001:db8::4","2001:db8::5"]});
        let a = json!({"name":"A","ingress":["lan"],"lines":[{"name":"ISP1","ipv4":path,"ipv6":v6},{"name":"ISP2","ipv4":other}]});
        let mut b = a.clone();
        b["name"] = json!("B");
        b["lines"][0]["ipv4"]["source"] = json!("192.0.2.4");
        let raw = json!({"wan":{"format":1,"policy":{"mode":"balance","preferred":"ISP1","nodes":[a,b]}}});
        let parse = |v| edit(&serde_json::from_value(v).unwrap(), &["A", "B"]);
        assert!(matches!(parse(raw.clone()).unwrap(), Edit::Replace(_)));
        for (ptr, value) in [
            ("/nodes/0/lines/1/name", json!("ISP1")),
            ("/preferred", json!("missing")),
            ("/nodes/0/lines/0/ipv4/targets/1", json!("198.51.100.1")),
            ("/nodes/0/lines/0/ipv4/gateway", json!("fe80::1")),
            ("/nodes/0/ingress/0", json!("eth2")),
        ] {
            let mut bad = raw.clone();
            *bad["wan"]["policy"].pointer_mut(ptr).unwrap() = value;
            assert!(parse(bad).is_err());
        }
        assert_eq!(parse(json!({})).unwrap(), Edit::Inherit);
        assert_eq!(parse(json!({"wan":{"format":1}})).unwrap(), Edit::Clear);
    }
}

pub mod health;
#[cfg(target_os = "linux")]
pub mod probe;

pub mod linux;

pub mod recovery;
pub mod runtime;
