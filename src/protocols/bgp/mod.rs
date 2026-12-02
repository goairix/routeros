//! 企业出口 eBGP 的逐节点配置模型。入站与出站前缀分开校验，省略实例继承基线，空实例清除。
//! 邻居的地址族决定清单中可用的前缀；链路本地 IPv6 邻居还须指定接口。
use crate::{interfaces::address::validate_device, routes::Route, transaction::Config};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Error, Result},
    net::{IpAddr, Ipv4Addr},
};

/// 邻居会话与两个方向的精确匹配策略。空列表表示该方向拒绝全部前缀。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Neighbor {
    pub address: IpAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    pub remote_as: u32,
    #[serde(default)]
    pub import: Vec<String>,
    #[serde(default)]
    pub export: Vec<String>,
}
/// 默认表中的单个本地 BGP 实例。节点之间可以属于同一 AS，router ID 必须唯一。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Instance {
    pub local_as: u32,
    pub router_id: Ipv4Addr,
    pub neighbors: Vec<Neighbor>,
}
pub type Nodes = BTreeMap<String, Instance>;
impl Instance {
    pub fn normalize(&mut self) -> Result<()> {
        if self.local_as == 0 || self.router_id.is_unspecified() {
            return Err(Error::other("BGP local AS and router ID must be nonzero"));
        }
        for peer in &mut self.neighbors {
            if peer.remote_as == 0
                || peer.remote_as == self.local_as
                || peer.address.is_multicast()
                || peer.address.is_unspecified()
                || peer.address.is_loopback()
                || peer.address == IpAddr::V4(Ipv4Addr::BROADCAST)
            {
                return Err(Error::other("invalid eBGP neighbor or remote AS"));
            }
            if let Some(dev) = &peer.interface {
                validate_device(dev)?;
                if !dev
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
                {
                    return Err(Error::other("invalid BGP interface"));
                }
            }
            if matches!(peer.address,IpAddr::V6(a) if a.is_unicast_link_local())
                && peer.interface.is_none()
            {
                return Err(Error::other("link-local BGP neighbor requires interface"));
            }
            for list in [&mut peer.import, &mut peer.export] {
                for p in list.iter_mut() {
                    *p = Route::canonical_key(p, 0)?.0;
                    if p.contains(':') != peer.address.is_ipv6() {
                        return Err(Error::other("BGP prefix family differs from neighbor"));
                    }
                }
                list.sort();
                if list.windows(2).any(|w| w[0] == w[1]) {
                    return Err(Error::other("duplicate BGP policy prefix"));
                }
            }
        }
        self.neighbors
            .sort_by(|a, b| (a.address, &a.interface).cmp(&(b.address, &b.interface)));
        if self.neighbors.windows(2).any(|w| {
            w[0].address == w[1].address
                && (w[0].interface == w[1].interface
                    || !matches!(w[0].address,IpAddr::V6(a) if a.is_unicast_link_local()))
        }) {
            return Err(Error::other("duplicate BGP neighbor"));
        }
        Ok(())
    }
}
/// 文件提交按节点替换完整 BGP 实例，其他协议和未编辑节点各自继承。
pub fn desired(config: &Config, base: &Nodes, members: &[&str]) -> Result<Nodes> {
    let mut result = base.clone();
    if let Some(raw) = config.get("protocols") {
        for (node, mut protocols) in super::Patch::parse(raw)?.nodes {
            if !members.contains(&node.as_str()) {
                return Err(Error::other(format!("unknown protocol node {node}")));
            }
            if let Some(value) = protocols.remove("bgp") {
                if value.as_object().is_some_and(|v| v.is_empty()) {
                    result.remove(&node);
                } else {
                    let mut instance: Instance = serde_json::from_value(value)?;
                    instance.normalize()?;
                    result.insert(node, instance);
                }
            }
        }
    }
    let mut ids = BTreeSet::new();
    if !result.values().all(|i| ids.insert(i.router_id)) {
        return Err(Error::other("duplicate BGP router ID"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn ebgp_model_validates_and_preserves_other_protocols() {
        let instance = json!({"local_as":65010,"router_id":"192.0.2.1","neighbors":[{"address":"2001:db8::2","remote_as":65020,"import":["::/0","2001:db8:100::/48"]}]});
        let cfg = |nodes| {
            serde_json::from_value(json!({"protocols":{"format":1,"nodes":nodes}})).unwrap()
        };
        let members = ["A", "B"];
        let baseline =
            desired(&cfg(json!({"A":{"bgp":instance}})), &Nodes::new(), &members).unwrap();
        let allowed = &baseline["A"].neighbors[0].import;
        assert_eq!(allowed.len(), 2);
        assert!(!allowed.contains(&"2001:db8:100::/49".into()));
        assert!(desired(&cfg(json!({"B":{"bgp":instance}})), &baseline, &members).is_err());
        assert_eq!(
            desired(&cfg(json!({"A":{"ospfv3":{}}})), &baseline, &members).unwrap(),
            baseline
        );
        assert!(
            desired(&cfg(json!({"A":{"bgp":{}}})), &baseline, &members)
                .unwrap()
                .is_empty()
        );
        for (key, val) in [
            ("remote_as", json!(65010)),
            ("export", json!(["0.0.0.0/0"])),
            ("address", json!("fe80::1")),
        ] {
            let mut bad = instance.clone();
            bad["neighbors"][0][key] = val;
            assert!(desired(&cfg(json!({"A":{"bgp":bad}})), &baseline, &members).is_err());
        }
    }
}
pub mod frr;
