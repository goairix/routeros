//! 接口地址意图保留主机位。节点和 VIP 分别归属，现场读取只在当前服务节点内进行。
use crate::transaction::Config;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{Error, Result},
    net::IpAddr,
    str::FromStr,
};

pub const KEY: &str = "interface_addresses";

/// 接口主机地址与前缀长度，字符串序列化与 iproute2 接受的 CIDR 一致。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Prefix {
    pub ip: IpAddr,
    pub len: u8,
}

impl FromStr for Prefix {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        let (ip, len) = s
            .split_once('/')
            .ok_or_else(|| Error::other("interface address requires CIDR"))?;
        let ip: IpAddr = ip.parse().map_err(Error::other)?;
        let len: u8 = len.parse().map_err(Error::other)?;
        if len > if ip.is_ipv4() { 32 } else { 128 }
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
        {
            return Err(Error::other(format!(
                "invalid unicast interface address {s}"
            )));
        }
        Ok(Self { ip, len })
    }
}
impl TryFrom<String> for Prefix {
    type Error = Error;
    fn try_from(s: String) -> Result<Self> {
        s.parse()
    }
}
impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.ip, self.len)
    }
}
impl From<Prefix> for String {
    fn from(p: Prefix) -> Self {
        p.to_string()
    }
}

/// 可跨节点传输的逻辑地址，不含 ifindex 或内核安装回执。
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    pub dev: String,
    pub cidr: Prefix,
}

pub fn validate_device(dev: &str) -> Result<()> {
    if dev.is_empty()
        || dev.len() > 15
        || dev.contains(['/', ':'])
        || dev.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(Error::other("invalid address interface name"));
    }
    Ok(())
}

/// 一份完整的期望清单。空集合可表达撤销，缺少必填字段不等同于空集合。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub format: u8,
    pub nodes: BTreeMap<String, Vec<Address>>,
    #[serde(rename = "virtual")]
    pub vip: Vec<Address>,
}
impl Default for Intent {
    fn default() -> Self {
        Self {
            format: 1,
            nodes: BTreeMap::new(),
            vip: Vec::new(),
        }
    }
}
impl Intent {
    /// 集合顺序不影响草稿差异；未配置地址的节点和空数组具有相同语义。
    pub fn canonicalize(&mut self) {
        self.nodes.retain(|_, entries| !entries.is_empty());
        for entries in self.nodes.values_mut() {
            entries.sort();
        }
        self.vip.sort();
    }
    pub fn parse(config: &Config) -> Result<Self> {
        serde_json::from_str(
            config
                .get(KEY)
                .ok_or_else(|| Error::other("missing interface_addresses"))?
                .get(),
        )
        .map_err(Error::other)
    }

    /// 先核对整份清单，包括只在对端执行的条目；同一 IP 不能在不同归属下重复出现。
    pub fn validate(&self, node: &str, peer: Option<&str>) -> Result<()> {
        if self.format != 1 {
            return Err(Error::other("unsupported interface address format"));
        }
        if peer.is_none() && !self.vip.is_empty() {
            return Err(Error::other("virtual addresses require HA"));
        }
        for id in self.nodes.keys() {
            if id != node && Some(id.as_str()) != peer {
                return Err(Error::other(format!("unknown address node {id}")));
            }
        }
        let mut keys = BTreeSet::new();
        for a in self.nodes.values().flatten().chain(&self.vip) {
            validate_device(&a.dev)?;
            if !keys.insert(a.cidr.ip) {
                return Err(Error::other(format!(
                    "duplicate interface IP {}",
                    a.cidr.ip
                )));
            }
        }
        Ok(())
    }
    pub fn node_addresses(&self, node: &str) -> &[Address] {
        self.nodes.get(node).map(Vec::as_slice).unwrap_or_default()
    }
}

/// 只报告当前节点的现场检查。备机也要检查将来接管所需的 VIP 出口。
pub(crate) fn check(
    config: &Config,
    node: &str,
    peer: Option<&str>,
    records: Option<&crate::routes::recovery::Records>,
) -> Result<Value> {
    let intent = Intent::parse(config)?;
    intent.validate(node, peer)?;
    let want = intent
        .node_addresses(node)
        .iter()
        .chain(&intent.vip)
        .cloned()
        .collect::<Vec<_>>();
    if let Some(r) = records
        && (r.context != crate::routes::linux::context()?
            || !r.restore_queue.is_empty()
            || r.journal.is_some())
    {
        return Err(Error::other(
            "local routing context or transaction is unresolved",
        ));
    }
    let old = records
        .iter()
        .flat_map(|r| &r.owned)
        .map(|i| i.route.clone())
        .collect::<Vec<_>>();
    let routes = crate::routes::desired(config, &old)?;
    let removed = old
        .into_iter()
        .filter(|r| !routes.contains(r))
        .collect::<Vec<_>>();
    records
        .and_then(|r| r.addresses.clone())
        .unwrap_or_default()
        .prepare(0, &want, &removed)?
        .check_routes(&routes)?;
    Ok(
        json!({"node":node,"scope":"local-preflight","node_addresses":intent.node_addresses(node),"virtual":intent.vip}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_model_validates_whole_cluster_and_preserves_host_bits() {
        for cidr in [
            "192.0.2.11/31",
            "192.0.2.11/32",
            "2001:db8::5/127",
            "2001:db8::5/128",
        ] {
            assert_eq!(cidr.parse::<Prefix>().unwrap().to_string(), cidr);
        }
        for cidr in ["192.0.2.1", "::1/129", "0.0.0.0/24", "ff02::1/64"] {
            assert!(cidr.parse::<Prefix>().is_err());
        }
        let mut i: Intent = serde_json::from_value(
            json!({"format":1,"nodes":{"A":[{"dev":"wan0","cidr":"192.0.2.11/31"}]},"virtual":[]}),
        )
        .unwrap();
        assert!(i.validate("A", Some("B")).is_ok());
        assert!(i.validate("local", None).is_err());
        i.vip.push(i.nodes["A"][0].clone());
        assert!(i.validate("A", Some("B")).is_err());
    }
}
