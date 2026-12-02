//! 多 WAN 草稿以可比较的命令路径保存，允许逐行补全；提交时还原为与文件输入相同的版本信封。
use routeros::wan::WanConfig;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Error, Result},
    net::IpAddr,
};
pub(super) type Lines = BTreeSet<Vec<String>>;

pub(super) fn lines(envelope: Option<Value>, ha: bool) -> Result<Lines> {
    let mut out = Lines::new();
    let Some(value) = envelope
        .and_then(|mut e| e.get_mut("policy").map(Value::take))
        .filter(|p| !p.is_null())
    else {
        return Ok(out);
    };
    let cfg: WanConfig = serde_json::from_value(value)?;
    out.insert(vec![
        "wan".into(),
        "mode".into(),
        serde_json::to_value(cfg.mode)?.as_str().unwrap().into(),
    ]);
    out.insert(vec!["wan".into(), "preferred".into(), cfg.preferred]);
    for n in cfg.nodes {
        let prefix = if ha {
            vec!["nodes".into(), n.name, "wan".into()]
        } else {
            vec!["wan".into()]
        };
        for dev in n.ingress {
            let mut row = prefix.clone();
            row.extend(["ingress".into(), dev]);
            out.insert(row);
        }
        for l in n.lines {
            for (f, p) in [("ipv4", l.ipv4), ("ipv6", l.ipv6)] {
                if let Some(p) = p {
                    let mut base = prefix.clone();
                    base.extend(["line".into(), l.name.clone(), f.into()]);
                    for (k, v) in [
                        ("dev", p.dev),
                        ("source", p.source.to_string()),
                        ("gateway", p.gateway.to_string()),
                    ]
                    .into_iter()
                    .chain(p.targets.into_iter().map(|t| ("target", t.to_string())))
                    {
                        let mut row = base.clone();
                        row.extend([k.into(), v]);
                        out.insert(row);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// 单值叶子替换旧值，多值叶子按成员增删。删除整个子树不留空节点。
pub(super) fn edit(lines: &mut Lines, set: bool, path: &[&str], ha: bool) -> Result<()> {
    let (local, tail) = match path {
        ["wan", tail @ ..] => (!ha, tail),
        ["nodes", _, "wan", tail @ ..] if ha => (true, tail),
        _ => return Err(Error::other("invalid WAN path")),
    };
    let mut row = path.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    if !set && path == ["wan"] {
        lines.clear();
        return Ok(());
    }
    if !set {
        let n = lines.len();
        lines.retain(|l| !l.starts_with(&row));
        if n == lines.len() {
            return Err(Error::other("WAN draft path is absent"));
        }
        return Ok(());
    }
    let many = match tail {
        ["mode", "balance" | "failover"] | ["preferred", _] if path[0] == "wan" => false,
        ["ingress", dev] if local => {
            routeros::interfaces::address::validate_device(dev)?;
            true
        }
        ["line", _, "ipv4" | "ipv6", "dev", dev] if local => {
            routeros::interfaces::address::validate_device(dev)?;
            false
        }
        [
            "line",
            _,
            f @ ("ipv4" | "ipv6"),
            k @ ("source" | "gateway" | "target"),
            ip,
        ] if local => {
            let ip: IpAddr = ip.parse().map_err(Error::other)?;
            if ip.is_ipv4() != (*f == "ipv4") {
                return Err(Error::other("WAN address family mismatch"));
            }
            *row.last_mut().unwrap() = ip.to_string();
            *k == "target"
        }
        _ => return Err(Error::other("invalid WAN edit; see set ?")),
    };
    if !many {
        lines.retain(|l| !l.starts_with(&row[..row.len() - 1]));
    }
    lines.insert(row);
    Ok(())
}

pub(super) fn envelope(lines: &Lines) -> Result<Value> {
    if lines.is_empty() {
        return Ok(json!({"format":1}));
    }
    let mut policy = json!({});
    let mut nodes = BTreeMap::new();
    let mut links = BTreeMap::new();
    for row in lines {
        let words = row.iter().map(String::as_str).collect::<Vec<_>>();
        let (name, rest) = match words.as_slice() {
            ["wan", r @ ..] => ("local", r),
            ["nodes", n, "wan", r @ ..] => (*n, r),
            _ => return Err(Error::other("invalid WAN draft")),
        };
        match rest {
            [k @ ("mode" | "preferred"), v] => policy[k] = json!(v),
            ["ingress", dev] => nodes.entry(name).or_insert_with(Vec::new).push(*dev),
            ["line", line, f, k, v] => {
                let l = links
                    .entry((name, *line))
                    .or_insert_with(|| json!({"name":line}));
                if *k == "target" {
                    if !l[f]["targets"].is_array() {
                        l[f]["targets"] = json!([])
                    }
                    l[f]["targets"].as_array_mut().unwrap().push(json!(v));
                } else {
                    l[f][k] = json!(v)
                }
                nodes.entry(name).or_default();
            }
            _ => return Err(Error::other("invalid WAN draft leaf")),
        }
    }
    policy["nodes"]=json!(nodes.into_iter().map(|(n,ingress)|json!({"name":n,"ingress":ingress,"lines":links.iter().filter(|((member,_),_)|*member==n).map(|(_,l)|l).collect::<Vec<_>>()})).collect::<Vec<_>>());
    Ok(json!({"format":1,"policy":policy}))
}
