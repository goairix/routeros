//! 协议树编辑与差异输出。未设置 router ID 的中间草稿可以展示，提交时须通过完整校验。
use routeros::protocols::ospf::{Family, Instance, Interface, Nodes};
use std::{
    collections::BTreeSet,
    io::{Error, Result},
    net::Ipv4Addr,
};

pub(super) fn edit(nodes: &mut Nodes, ha: bool, set: bool, path: &[&str]) -> Result<()> {
    let (n, f, rest) = match path {
        ["nodes", n, "protocols", f, rest @ ..] if ha => (*n, Family::parse(f)?, rest),
        ["protocols", f, rest @ ..] if !ha => ("local", Family::parse(f)?, rest),
        _ => return Err(Error::other("OSPF 路径与部署模式不符")),
    };
    let mut next = nodes.clone();
    let map = next.entry(n.into()).or_default();
    if !set && !map.contains_key(&f) {
        return Err(Error::other("草稿中没有这个协议实例"));
    }
    let i = map.entry(f).or_insert_with(|| Instance {
        router_id: Ipv4Addr::UNSPECIFIED,
        interfaces: vec![],
    });
    match rest {
        [] if !set => {
            map.remove(&f);
        }
        ["router-id", id] if set => {
            let v: Ipv4Addr = id.parse().map_err(Error::other)?;
            if v.is_unspecified() {
                return Err(Error::other("OSPF router ID must be nonzero"));
            }
            i.router_id = v;
        }
        ["router-id"] if !set => {
            i.router_id = Ipv4Addr::UNSPECIFIED;
        }
        ["area", "0.0.0.0", "interface", dev, tail @ ..]
            if tail.is_empty() || tail == ["passive"] =>
        {
            routeros::interfaces::address::validate_device(dev)?;
            let pos = i.interfaces.iter().position(|a| a.dev == *dev);
            if set {
                let new = Interface {
                    dev: (*dev).into(),
                    area: Ipv4Addr::UNSPECIFIED,
                    passive: !tail.is_empty(),
                };
                if let Some(idx) = pos {
                    i.interfaces[idx] = new;
                } else {
                    i.interfaces.push(new);
                }
                i.interfaces.sort_by(|a, b| a.dev.cmp(&b.dev));
            } else {
                let idx = pos.ok_or_else(|| Error::other("草稿中没有这个 OSPF 接口"))?;
                if tail.is_empty() {
                    i.interfaces.remove(idx);
                } else {
                    i.interfaces[idx].passive = false;
                }
            }
        }
        _ => return Err(Error::other("无效的 OSPF 配置路径，输入 set ? 查看语法")),
    }
    next.retain(|_, m| !m.is_empty());
    *nodes = next;
    Ok(())
}
pub(super) fn lines(nodes: &Nodes, ha: bool) -> BTreeSet<String> {
    let mut lines = BTreeSet::new();
    for (n, families) in nodes {
        for (f, i) in families {
            let node = if ha {
                format!("nodes {} ", n.escape_debug())
            } else {
                String::new()
            };
            let prefix = format!("set {node}protocols {}", f.name());
            if !i.router_id.is_unspecified() {
                lines.insert(format!("{prefix} router-id {}", i.router_id));
            }
            for a in &i.interfaces {
                lines.insert(format!(
                    "{prefix} area {} interface {}{}",
                    a.area,
                    a.dev.escape_debug(),
                    if a.passive { " passive" } else { "" }
                ));
            }
        }
    }
    lines
}
