//! eBGP 配置树的草稿编辑与差异展示。零值只表示尚未填写的字段，提交时必须通过完整实例校验。
use routeros::{
    protocols::bgp::{Instance, Neighbor, Nodes},
    routes::Route,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{Error, Result},
    net::{IpAddr, Ipv4Addr},
};

/// 从已确认的双协议快照中提取 BGP；余下的节点对象沿用 OSPF 的解码器。
pub(super) fn take(nodes: &mut Value) -> Result<Nodes> {
    let mut result = Nodes::new();
    for (id, node) in nodes
        .as_object_mut()
        .ok_or_else(|| Error::other("invalid protocol nodes"))?
    {
        if let Some(i) = node
            .as_object_mut()
            .ok_or_else(|| Error::other("invalid protocol instance"))?
            .remove("bgp")
        {
            result.insert(id.clone(), serde_json::from_value(i)?);
        }
    }
    Ok(result)
}
/// 只发送本次编辑过的实例；空对象清除单个节点。
pub(super) fn patch(old: &Nodes, new: &Nodes, changes: &mut Value) -> Result<()> {
    for key in old.keys().chain(new.keys()) {
        if old.get(key) != new.get(key) {
            changes["nodes"][key]["bgp"] = if let Some(i) = new.get(key) {
                let mut i = i.clone();
                i.normalize()?;
                json!(i)
            } else {
                json!({})
            };
        }
    }
    Ok(())
}
fn asn(text: &str) -> Result<u32> {
    text.parse()
        .ok()
        .filter(|n| *n != 0)
        .ok_or_else(|| Error::other("expected nonzero 32-bit AS number"))
}

pub(super) fn edit(nodes: &mut Nodes, ha: bool, set: bool, path: &[&str]) -> Result<()> {
    let (id, fields) = match path {
        ["protocols", "bgp", fields @ ..] if !ha => ("local", fields),
        ["nodes", id, "protocols", "bgp", fields @ ..] if ha => (*id, fields),
        _ => return Err(Error::other("BGP path differs from deployment mode")),
    };
    if !set && !nodes.contains_key(id) {
        return Err(Error::other("missing BGP instance"));
    }
    if !set && fields.is_empty() {
        nodes.remove(id);
        return Ok(());
    }
    let mut i = nodes.get(id).cloned().unwrap_or(Instance {
        local_as: 0,
        router_id: Ipv4Addr::UNSPECIFIED,
        neighbors: vec![],
    });
    match fields {
        ["local-as", v] if set => i.local_as = asn(v)?,
        ["router-id", v] if set => {
            i.router_id = v
                .parse()
                .ok()
                .filter(|v: &Ipv4Addr| !v.is_unspecified())
                .ok_or_else(|| Error::other("invalid BGP router ID"))?
        }
        ["local-as"] if !set => i.local_as = 0,
        ["router-id"] if !set => i.router_id = Ipv4Addr::UNSPECIFIED,
        ["neighbor", addr, tail @ ..] => {
            let address: IpAddr = addr.parse().map_err(Error::other)?;
            let pos = i.neighbors.iter().position(|n| n.address == address);
            if !set && pos.is_none() {
                return Err(Error::other("missing BGP neighbor"));
            }
            if !set && tail.is_empty() {
                i.neighbors.remove(pos.unwrap());
            } else {
                let pos = pos.unwrap_or_else(|| {
                    i.neighbors.push(Neighbor {
                        address,
                        remote_as: 0,
                        interface: None,
                        import: vec![],
                        export: vec![],
                    });
                    i.neighbors.len() - 1
                });
                let n = &mut i.neighbors[pos];
                match tail {
                    ["remote-as", v] if set => n.remote_as = asn(v)?,
                    ["remote-as"] if !set => n.remote_as = 0,
                    ["interface", dev] if set => {
                        routeros::interfaces::address::validate_device(dev)?;
                        n.interface = Some((*dev).into());
                    }
                    ["interface"] if !set => n.interface = None,
                    [dir @ ("import" | "export"), prefix] => {
                        let p = Route::canonical_key(prefix, 0)?.0;
                        if address.is_ipv6() != p.contains(':') {
                            return Err(Error::other("BGP prefix family differs from neighbor"));
                        }
                        let list = if *dir == "import" {
                            &mut n.import
                        } else {
                            &mut n.export
                        };
                        if set {
                            if !list.contains(&p) {
                                list.push(p);
                                list.sort();
                            }
                        } else {
                            list.remove(
                                list.iter()
                                    .position(|v| v == &p)
                                    .ok_or_else(|| Error::other("missing BGP prefix"))?,
                            );
                        }
                    }
                    _ => return Err(Error::other("invalid BGP neighbor path")),
                }
            }
            i.neighbors.sort_by_key(|n| n.address);
        }
        _ => return Err(Error::other("invalid BGP instance path")),
    }
    nodes.insert(id.into(), i);
    Ok(())
}
pub(super) fn lines(nodes: &Nodes, ha: bool) -> BTreeSet<String> {
    let mut lines = BTreeSet::new();
    for (id, i) in nodes {
        let base = if ha {
            format!("set nodes {} protocols bgp", id.escape_debug())
        } else {
            "set protocols bgp".into()
        };
        if i.local_as != 0 {
            lines.insert(format!("{base} local-as {}", i.local_as));
        }
        if !i.router_id.is_unspecified() {
            lines.insert(format!("{base} router-id {}", i.router_id));
        }
        for n in &i.neighbors {
            let peer = format!("{base} neighbor {}", n.address);
            if n.remote_as != 0 {
                lines.insert(format!("{peer} remote-as {}", n.remote_as));
            }
            if let Some(dev) = &n.interface {
                lines.insert(format!("{peer} interface {}", dev.escape_debug()));
            }
            for (dir, list) in [("import", &n.import), ("export", &n.export)] {
                for p in list {
                    lines.insert(format!("{peer} {dir} {p}"));
                }
            }
        }
    }
    lines
}
