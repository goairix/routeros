//! 双栈 OSPF 配置模型。文件按节点、协议覆盖受管基线；缺省继承，空对象撤销实例。
//! 此处只处理配置意图，现有 Linux 路由或 FRR 配置本身不能证明管理权。
use crate::{interfaces::address::validate_device, transaction::Config};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Error, Result},
    net::Ipv4Addr,
};

/// 协议名称也是文件配置与编辑树的键，两种地址族独立启停。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Family {
    /// OSPFv2，通告 IPv4 前缀。
    #[serde(rename = "ospf")]
    V2,
    /// OSPFv3，通告 IPv6 前缀。
    #[serde(rename = "ospfv3")]
    V3,
}

/// 一个加入区域的接口。被动接口通告前缀但不建立邻接。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    pub dev: String,
    pub area: Ipv4Addr,
    #[serde(default)]
    pub passive: bool,
}

/// 节点实例的完整目标，接口名称排序后用于精确比较。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Instance {
    pub router_id: Ipv4Addr,
    pub interfaces: Vec<Interface>,
}

pub type Nodes = BTreeMap<String, BTreeMap<Family, Instance>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    format: u8,
    nodes: BTreeMap<String, BTreeMap<Family, Change>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Change {
    Set(Instance),
    Clear(Empty),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

/// 将显式协议子树合并到有持久所有权记录的基线。不同节点不能使用相同协议的同一 ID。
pub fn desired(config: &Config, owned: &Nodes, members: &[&str]) -> Result<Nodes> {
    let mut result = owned.clone();
    if let Some(raw) = config.get("protocols") {
        let patch: Patch = serde_json::from_str(raw.get())
            .map_err(|e| Error::other(format!("invalid OSPF config: {e}")))?;
        if patch.format != 1 {
            return Err(Error::other("unsupported OSPF format"));
        }
        for (node, changes) in patch.nodes {
            if !members.contains(&node.as_str()) {
                return Err(Error::other(format!("unknown OSPF node {node}")));
            }
            let entry = result.entry(node).or_default();
            for (family, change) in changes {
                match change {
                    Change::Clear(_) => {
                        entry.remove(&family);
                    }
                    Change::Set(mut instance) => {
                        if instance.router_id.is_unspecified() {
                            return Err(Error::other("OSPF router ID must be nonzero"));
                        }
                        instance.interfaces.sort_by(|a, b| a.dev.cmp(&b.dev));
                        for i in &instance.interfaces {
                            validate_device(&i.dev)?;
                            if !i
                                .dev
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
                                || !i.area.is_unspecified()
                            {
                                return Err(Error::other(
                                    "invalid OSPF interface or non-backbone area",
                                ));
                            }
                        }
                        if instance.interfaces.windows(2).any(|p| p[0].dev == p[1].dev) {
                            return Err(Error::other("duplicate OSPF interface"));
                        }
                        entry.insert(family, instance);
                    }
                }
            }
        }
    }
    result.retain(|_, v| !v.is_empty());
    let mut ids = BTreeSet::new();
    for instances in result.values() {
        for (&f, i) in instances {
            if !ids.insert((f, i.router_id)) {
                return Err(Error::other("duplicate OSPF router ID"));
            }
        }
    }
    Ok(result)
}

/// 未绑定执行器时，显式请求不能以普通不透明 JSON 成功提交。
pub(crate) fn unavailable(config: &Config, members: &[&str]) -> Result<()> {
    if config.contains_key("protocols") {
        desired(config, &Nodes::new(), members)?;
        return Err(Error::other("OSPF backend not enabled"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn cfg(nodes: Value) -> Config {
        serde_json::from_value(json!({"protocols":{"format":1,"nodes":nodes}})).unwrap()
    }
    #[test]
    fn ospf_model_merge_and_validate() {
        let i = json!({"router_id":"192.0.2.1","interfaces":[{"area":"0.0.0.0","dev":"lan0"}]});
        let members = ["A", "B"];
        let owned = desired(
            &cfg(json!({"A":{"ospf":i,"ospfv3":i}})),
            &Nodes::new(),
            &members,
        )
        .unwrap();
        assert_eq!(desired(&Config::new(), &owned, &members).unwrap(), owned);
        let changed = desired(&cfg(json!({"A":{"ospfv3":{}}})), &owned, &members).unwrap();
        assert_eq!(changed["A"].len(), 1);
        assert!(changed["A"].contains_key(&Family::V2));
        for bad in [
            json!({"B":{"ospf":i}}),
            json!({"A":{"ospf":null}}),
            json!({"C":{}}),
        ] {
            assert!(desired(&cfg(bad), &owned, &members).is_err());
        }
        for bad in [
            json!([{"dev":"a","area":"0.0.0.1"}]),
            json!([{"dev":"a\nb","area":"0.0.0.0"}]),
            json!([{"dev":"a","area":"0.0.0.0"},{"dev":"a","area":"0.0.0.0"}]),
        ] {
            let mut item = i.clone();
            item["interfaces"] = bad;
            assert!(desired(&cfg(json!({"A":{"ospf":item}})), &owned, &members).is_err());
        }
    }
}

pub mod frr;

pub mod recovery;

impl Family {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "ospf" => Ok(Self::V2),
            "ospfv3" => Ok(Self::V3),
            _ => Err(Error::other("expected ospf or ospfv3")),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::V2 => "ospf",
            Self::V3 => "ospfv3",
        }
    }
}

/// 草稿只提交有变化的实例；对原来存在但已删除的实例显式发送空对象。
pub fn patch(before: &Nodes, after: &Nodes) -> serde_json::Value {
    let mut nodes = BTreeMap::new();
    for n in before.keys().chain(after.keys()) {
        let mut changes = BTreeMap::new();
        for f in [Family::V2, Family::V3] {
            let old = before.get(n).and_then(|v| v.get(&f));
            let new = after.get(n).and_then(|v| v.get(&f));
            if old != new {
                changes.insert(
                    f,
                    new.map_or_else(|| serde_json::json!({}), |i| serde_json::json!(i)),
                );
            }
        }
        if !changes.is_empty() {
            nodes.insert(n, changes);
        }
    }
    serde_json::json!({"format":1,"nodes":nodes})
}
