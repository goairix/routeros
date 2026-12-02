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
        if let Some(dev) = &n.interface
            && matches!(n.address,std::net::IpAddr::V6(a) if a.is_unicast_link_local())
        {
            peers.push(format!("neighbor {peer} interface {dev}"));
        }
        peers.push(format!("neighbor {peer} remote-as {}", n.remote_as));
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
