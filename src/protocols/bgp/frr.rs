//! 将已校验实例编译为默认拒绝的 FRR 策略；相同内容的前缀表复用同一不可变名称。
use super::Instance;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Error, Result},
};

/// 按受管对象内容命名，策略切换可同时保留旧对象和新对象，直到引用回读完成。
fn name(kind: &str, bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut id = format!("ROS_BGP_{kind}_");
    for b in &ring::digest::digest(&ring::digest::SHA256, bytes).as_ref()[..12] {
        write!(id, "{b:02x}").expect("writing to String");
    }
    id
}
/// 新实例仅在过滤器均已安装后激活邻居；publish=false 仍允许学习入站前缀。
pub fn commands(
    instance: &Instance,
    publish: bool,
    uplinks: &BTreeSet<String>,
) -> Result<Vec<String>> {
    for dev in uplinks {
        crate::interfaces::address::validate_device(dev)?;
        if !dev
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
        {
            return Err(Error::other("invalid BGP uplink name"));
        }
    }
    if !instance.neighbors.is_empty() && uplinks.is_empty() {
        return Err(Error::other("missing BGP uplink evidence"));
    }
    let mut instance = instance.clone();
    instance.normalize()?;
    let mut globals = BTreeMap::<String, Vec<String>>::new();
    let mut peers = Vec::new();
    let mut families: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut exports = BTreeMap::<&str, BTreeSet<String>>::new();
    let path = "ROS_BGP_ORIGIN";
    globals.insert(
        path.into(),
        vec![format!("bgp as-path access-list {path} seq 5 permit ^$")],
    );
    for n in &instance.neighbors {
        let v6 = n.address.is_ipv6();
        let (family, ip) = if v6 { ("ipv6", "ipv6") } else { ("ipv4", "ip") };
        let peer = n.address.to_string();
        peers.push(format!("neighbor {peer} remote-as {}", n.remote_as));
        if let Some(dev) = &n.interface
            && matches!(n.address,std::net::IpAddr::V6(a) if a.is_unicast_link_local())
        {
            peers.push(format!("neighbor {peer} interface {dev}"));
        }
        let af = families.entry(family).or_default();
        for (dir, prefixes) in [
            ("in", n.import.as_slice()),
            ("out", if publish { n.export.as_slice() } else { &[] }),
        ] {
            let list = prefix_list(&mut globals, ip, prefixes)?;
            let map = name("MAP", format!("{dir}/{list}").as_bytes());
            let mut m = vec![format!("route-map {map} deny 100"), "exit".into()];
            if !prefixes.is_empty() {
                m.extend([
                    format!("route-map {map} permit 10"),
                    format!("match {ip} address prefix-list {list}"),
                ]);
                if dir == "out" {
                    m.push(format!("match as-path {path}"));
                }
                m.push("exit".into());
            }
            globals.insert(map.clone(), m);
            af.push(format!("neighbor {peer} route-map {map} {dir}"));
        }
        af.push(format!("neighbor {peer} activate"));
        exports
            .entry(family)
            .or_default()
            .extend(n.export.iter().cloned());
    }
    for (family, prefixes) in exports {
        if prefixes.is_empty() {
            continue;
        }
        let ip = if family == "ipv4" { "ip" } else { "ipv6" };
        let list = prefix_list(&mut globals, ip, &prefixes.into_iter().collect::<Vec<_>>())?;
        let map = name(
            "SRC",
            format!(
                "{list}/{}",
                uplinks.iter().cloned().collect::<Vec<_>>().join(",")
            )
            .as_bytes(),
        );
        let mut rules = vec![
            format!("route-map {map} deny 5"),
            format!("match {ip} next-hop type blackhole"),
            "exit".into(),
        ];
        for (index, dev) in uplinks.iter().enumerate() {
            rules.extend([
                format!("route-map {map} deny {}", 10 + index),
                format!("match interface {dev}"),
                "exit".into(),
            ]);
        }
        rules.extend([
            format!("route-map {map} permit {}", 10 + uplinks.len()),
            format!("match {ip} address prefix-list {list}"),
            "exit".into(),
        ]);
        globals.insert(map.clone(), rules);
        for source in [
            "connected",
            "static",
            "kernel",
            if family == "ipv4" { "ospf" } else { "ospf6" },
        ] {
            families
                .entry(family)
                .or_default()
                .push(format!("redistribute {source} route-map {map}"));
        }
    }
    let mut result = globals.into_values().flatten().collect::<Vec<_>>();
    result.extend([
        format!("router bgp {}", instance.local_as),
        "no bgp default ipv4-unicast".into(),
        format!("bgp router-id {}", instance.router_id),
        "bgp ebgp-requires-policy".into(),
    ]);
    result.extend(peers);
    for (family, commands) in families {
        result.push(format!("address-family {family} unicast"));
        result.extend(commands);
        result.push("exit-address-family".into());
    }
    result.push("exit".into());
    Ok(result)
}
fn prefix_list(
    globals: &mut BTreeMap<String, Vec<String>>,
    ip: &str,
    prefixes: &[String],
) -> Result<String> {
    let list = name("PL", format!("{ip}/{}", prefixes.join(",")).as_bytes());
    let mut lines = Vec::new();
    for (i, p) in prefixes.iter().enumerate() {
        let seq = u32::try_from(i + 1)
            .ok()
            .and_then(|v| v.checked_mul(5))
            .ok_or_else(|| Error::other("BGP prefix-list sequence exhausted"))?;
        lines.push(format!("{ip} prefix-list {list} seq {seq} permit {p}"));
    }
    globals.insert(list.clone(), lines);
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ebgp_frr_rejects_external_references() {
        let text = "frr version 8.4.4\nfrr defaults traditional\nroute-map FOREIGN permit 5\n match ip address prefix-list ROS_BGP_PL_x\nexit\n";
        assert!(Running::parse(text).is_err());
        assert!(Running::parse("frr version 8.4.4\nfrr defaults traditional\nrouter bgp 65010\n bgp router-id 192.0.2.1\nexit\n").unwrap().0.len()==2);
    }
}

use crate::protocols::frr::Binding;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 一项 FRR 配置及其所在上下文。地址族目录可为空，只有其中的实际命令产生所有权。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Line {
    pub context: Vec<String>,
    pub text: String,
}
/// 仅包含默认 BGP 实例和本项目命名空间的策略对象；观察到外部引用即停止写入。
#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Running(pub BTreeSet<Line>);
fn owned_top(text: &str) -> bool {
    let words: Vec<_> = text.split_whitespace().collect();
    match words.as_slice() {
        ["router", "bgp", _] => true,
        ["route-map", name, ..]
        | ["ip" | "ipv6", "prefix-list", name, ..]
        | ["bgp", "as-path", "access-list", name, ..] => name.starts_with("ROS_BGP_"),
        _ => false,
    }
}
impl Running {
    pub fn parse(text: &str) -> Result<Self> {
        if !text.starts_with("frr version ")
            || !text.ends_with('\n')
            || !text.lines().any(|s| s == "frr defaults traditional")
        {
            return Err(Error::other(
                "unsupported or incomplete BGP running configuration",
            ));
        }
        let mut result = Self::default();
        let mut context = Vec::<String>::new();
        for raw in text.lines() {
            let command = raw.trim();
            if command.is_empty() || command == "!" {
                continue;
            }
            if command == "exit-address-family" {
                context.truncate(1);
                continue;
            }
            if command == "exit" || command == "end" {
                context.clear();
                continue;
            }
            if !raw.starts_with(' ') {
                context.clear();
            }
            if context.len() == 1 && command.starts_with("address-family ") {
                context.push(command.into());
                continue;
            }
            let owned = owned_top(context.first().map(String::as_str).unwrap_or(command));
            if owned {
                result.0.insert(Line {
                    context: context.clone(),
                    text: command.into(),
                });
            } else if command
                .split_whitespace()
                .any(|x| x.starts_with("ROS_BGP_"))
            {
                return Err(Error::other(format!("external FRR reference: {command}")));
            }
            if context.is_empty()
                && (command.starts_with("router ")
                    || command.starts_with("route-map ")
                    || !owned && !raw.starts_with(' '))
            {
                context.push(command.into());
            }
        }
        Ok(result)
    }
    /// 将同一受管目标编译成有依赖顺序的条目，用于现场差异与逐项回读。
    pub fn ordered(
        instance: Option<&Instance>,
        publish: bool,
        links: &BTreeSet<String>,
    ) -> Result<Vec<Line>> {
        let mut lines = vec![];
        let mut context = Vec::<String>::new();
        if let Some(i) = instance {
            for text in commands(i, publish, links)? {
                match text.as_str() {
                    "exit" => context.clear(),
                    "exit-address-family" => context.truncate(1),
                    "bgp ebgp-requires-policy" => (), // 此处只接受 traditional；显式关闭会出现在现场投影中并产生冲突。
                    _ if text.starts_with("address-family ") => context.push(text),
                    _ => {
                        lines.push(Line {
                            context: context.clone(),
                            text: text.clone(),
                        });
                        if text.starts_with("router bgp ") || text.starts_with("route-map ") {
                            context.push(text);
                        }
                    }
                }
            }
        }
        Ok(lines)
    }
}
pub fn read_running(binding: &Binding) -> Result<Running> {
    Running::parse(&binding.session("bgpd")?.cmd("write terminal")?)
}
/// 来自对应地址族的邻居、实际接受以及实际发出的路由分别返回。
pub fn read_peer(binding: &Binding, peer: std::net::IpAddr) -> Result<Value> {
    let family = if peer.is_ipv4() { "ipv4" } else { "ipv6" };
    let mut v = serde_json::json!({});
    let mut s = binding.session("bgpd")?;
    v["neighbor"] = serde_json::from_str(&s.cmd(&format!("show bgp neighbors {peer} json"))?)?;
    for (field, suffix) in [
        ("accepted", " routes"),
        ("advertised", " advertised-routes"),
    ] {
        v[field] = serde_json::from_str(&s.cmd(&format!(
            "show bgp {family} unicast neighbors {peer}{suffix} json"
        ))?)?;
    }
    Ok(v)
}

/// 在内核双向封锁期间硬复位受管邻居，关掉任何仍装有旧 UPDATE 的 socket。
pub(crate) fn reset_peer(binding: &Binding, peer: std::net::IpAddr) -> Result<()> {
    binding.session("bgpd")?.cmd(&format!("clear bgp {peer}"))?;
    Ok(())
}
