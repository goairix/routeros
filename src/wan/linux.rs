//! Linux 多 WAN 数据面。独立查表与终止规则防止固定线路失效后落回另一条默认路由。
//! 协调器须先持有命名空间写锁、持久化前后意图，再调用 transition。每次变更均校验现场。
use super::{Node, Path, invalid};
use crate::iproute2;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Error, Result, Write},
    process::{Command, Stdio},
};

/// 使用标记中的高四位；其余位留给已有的分类策略。
const MASK: u32 = 0x0f00_0000;
const KEEP: u32 = !MASK;
const CHECK: u32 = 3 << 24;
const TABLE: u32 = 18901;
const PRIORITY: u32 = 32759;
/// 首包交给 RPDB 再验一次非默认目的（包括黑洞和禁止路由），该位不写入 conntrack。
const FIRST: u32 = 4 << 24;
const NAME: &str = "routeros_wan";

/// 业务连接与本机探测共享同一条线路的策略表。
pub(crate) fn line_mark(slot: usize) -> Result<u32> {
    match slot {
        0 => Ok(1 << 24),
        1 => Ok(2 << 24),
        _ => Err(invalid("unknown WAN slot")),
    }
}

/// 内核意图不含命令文本，磁盘数据每次生成命令前需重新验证。
#[derive(Clone, Default, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Plane {
    pub node: Option<Node>,
    /// 第一个下标为 IPv4/IPv6，第二个下标为按逻辑线路名排序的出口。
    pub exits: [[bool; 2]; 2],
    /// 清除策略后原流可继续使用原查表路径。新流跳过分类。
    pub draining: bool,
}

impl Plane {
    pub fn build(node: &Node, exits: [[bool; 2]; 2]) -> Result<Self> {
        let mut node = node.clone();
        node.lines.sort_by(|a, b| a.name.cmp(&b.name));
        node.ingress.sort();
        let plane = Self {
            node: Some(node),
            exits,
            draining: false,
        };
        plane.validate()?;
        Ok(plane)
    }
    pub(super) fn validate(&self) -> Result<()> {
        if self.draining && self.exits.iter().flatten().any(|&on| on) {
            return Err(invalid("draining plane still selects new connections"));
        }
        if let Some(n) = &self.node {
            let cfg = super::WanConfig {
                nodes: vec![n.clone()],
                preferred: n.lines[0].name.clone(),
                mode: super::Mode::Failover,
            };
            cfg.validate(&[&n.name])?;
            if n.lines[0].name >= n.lines[1].name {
                return Err(invalid("unstable line ordering"));
            }
            for (i, line) in n.lines.iter().enumerate() {
                if self.exits[0][i] && line.ipv4.is_none()
                    || self.exits[1][i] && line.ipv6.is_none()
                {
                    return Err(invalid("selected line lacks address family"));
                }
            }
        } else if self != &Self::default() {
            return Err(invalid("empty plane has active policy"));
        }
        Ok(())
    }
    fn path(&self, f: usize, i: usize) -> Option<&Path> {
        self.node.as_ref().and_then(|n| {
            if f == 0 {
                n.lines[i].ipv4.as_ref()
            } else {
                n.lines[i].ipv6.as_ref()
            }
        })
    }
    /// nft 用单一批次替换分类器，恢复标记先于健康集合判断，回包不重选。
    fn batch(&self) -> String {
        let Some(n) = &self.node else {
            return String::new();
        };
        let mut s = format!(
            "create table inet {NAME}\nadd chain inet {NAME} classify {{ type filter hook prerouting priority mangle; policy accept; }}\n"
        );
        let mut rule = |v: String| s.push_str(&format!("add rule inet {NAME} classify {v}\n"));
        let devs = n
            .ingress
            .iter()
            .map(|d| format!("\"{d}\""))
            .collect::<Vec<_>>()
            .join(", ");
        rule(format!("iifname != {{ {devs} }} return"));
        rule("ct direction reply return".into());
        rule("meta l4proto != { tcp, udp } return".into());
        for slot in 1..=2 {
            let mark = slot << 24;
            rule(format!(
                "ct mark & {MASK:#x} == {mark:#x} meta mark set meta mark & {KEEP:#x} | {mark:#x} return"
            ));
        }
        if self.draining {
            return s;
        }
        rule("ct state != new return".into());
        rule(format!("meta mark & {MASK:#x} != 0 return"));
        rule(format!("ct mark & {MASK:#x} != 0 return"));
        // 用临时 mark 单独查询“外部策略或更具体路由”，查询后立即恢复保留位。
        // 未绑定连接只有在查表未命中时才获得运营商标记。
        rule(format!("meta mark set meta mark | {CHECK:#x}"));
        rule(format!(
            "fib daddr . mark oif != 0 meta mark set meta mark & {KEEP:#x} return"
        ));
        rule(format!("meta mark set meta mark & {KEEP:#x}"));
        for (family, exits) in self.exits.iter().enumerate() {
            if self.path(family, 0).is_none() && self.path(family, 1).is_none() {
                continue;
            }
            let proto = if family == 0 { "ip" } else { "ip6" };
            let nf = if family == 0 { "ipv4" } else { "ipv6" };
            for (i, eligible) in exits.iter().enumerate() {
                if !eligible {
                    continue;
                }
                let hash = if *exits == [true, true] && i == 0 {
                    format!(
                        "jhash {proto} saddr . {proto} daddr . meta l4proto . th sport . th dport mod 2 seed 42 == 0 "
                    )
                } else {
                    String::new()
                };
                let mark = ((i + 1) as u32) << 24;
                let first = mark | FIRST;
                rule(format!(
                    "meta nfproto {nf} {hash}ct mark set ct mark | {mark:#x} meta mark set meta mark | {first:#x} return"
                ));
            }
            if *exits == [false, false] {
                rule(format!("meta nfproto {nf} drop"))
            }
        }
        s
    }
}

fn run(args: &[&str], input: &str) -> Result<String> {
    let mut p = Command::new("/usr/bin/timeout")
        .args(["-k", "1", "4"])
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let sent = p.stdin.take().unwrap().write_all(input.as_bytes());
    let out = p.wait_with_output()?;
    if !out.status.success() {
        return Err(Error::other(format!(
            "WAN {}: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    sent?;
    String::from_utf8(out.stdout).map_err(Error::other)
}

/// 在空网络空间中通过同版本 nft 编译出期望回读，避免依赖表达式的打印格式。
fn expected(plane: &Plane) -> Result<Option<String>> {
    if plane.node.is_none() {
        return Ok(None);
    }
    run(
        &[
            "/usr/bin/unshare",
            "--net",
            "/bin/sh",
            "-ec",
            "/usr/sbin/nft -f - && /usr/sbin/nft -s list table inet routeros_wan",
        ],
        &plane.batch(),
    )
    .map(Some)
}
fn current() -> Result<Option<String>> {
    let tables = run(&["/usr/sbin/nft", "list", "tables"], "")?;
    if tables.lines().any(|s| s == "table inet routeros_wan") {
        Ok(Some(run(
            &["/usr/sbin/nft", "-s", "list", "table", "inet", NAME],
            "",
        )?))
    } else {
        Ok(None)
    }
}

/// 以地址族、保留表号或规则优先级作为内核唯一键。外部增加第二条同键对象也算冲突。
#[derive(Clone, Copy, Debug, Ord, PartialOrd, Eq, PartialEq)]
enum Key {
    Rule(usize, u32),
    Route(usize, u32),
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct Entry {
    args: Vec<String>,
    row: Value,
}
type Entries = BTreeMap<Key, Entry>;

fn entries(plane: &Plane) -> Entries {
    let mut out = Entries::new();
    for f in 0..2 {
        if plane.path(f, 0).is_none() && plane.path(f, 1).is_none() {
            continue;
        }
        let mut rule = |offset: u32, mark: u32, mask: u32, action: &str, attr: Value| {
            let priority = PRIORITY + offset;
            let args = format!("pref {priority} fwmark {mark:#x}/{mask:#x} {action}");
            let mut row = json!({"priority":priority,"src":"all","fwmark":format!("{mark:#x}"),"fwmask":format!("{mask:#x}")});
            row.as_object_mut()
                .unwrap()
                .extend(attr.as_object().unwrap().clone());
            out.insert(
                Key::Rule(f, priority),
                Entry {
                    args: args.split_whitespace().map(str::to_owned).collect(),
                    row,
                },
            );
        };
        rule(
            0,
            FIRST,
            FIRST,
            "lookup main suppress_prefixlength 0",
            json!({"table":"254","suppress_prefixlen":0}),
        );
        rule(
            1,
            CHECK,
            MASK,
            "lookup main suppress_prefixlength 0",
            json!({"table":"254","suppress_prefixlen":0}),
        );
        rule(2, CHECK, MASK, "unreachable", json!({"action":"7"}));
        for i in 0..2 {
            let table = TABLE + i;
            let mark = line_mark(i as usize).expect("two line slots");
            rule(
                3 + 2 * i,
                mark,
                MASK & !FIRST,
                &format!("lookup {table}"),
                json!({"table":table.to_string()}),
            );
            rule(
                4 + 2 * i,
                mark,
                MASK & !FIRST,
                "unreachable",
                json!({"action":"7"}),
            );
        }
        for i in 0..2 {
            let Some(p) = plane.path(f, i) else { continue };
            let table = TABLE + i as u32;
            let args = format!(
                "table {table} default via {} dev {} proto 4 metric 21",
                p.gateway, p.dev
            );
            let mut row = json!({"dst":"default","gateway":p.gateway,"dev":p.dev,"table":table.to_string(),"protocol":"4","metric":21,"flags":[]});
            if f == 1 {
                row["pref"] = json!("medium")
            }
            out.insert(
                Key::Route(f, table),
                Entry {
                    args: args.split_whitespace().map(str::to_owned).collect(),
                    row,
                },
            );
        }
    }
    out
}
fn family(f: usize) -> &'static str {
    if f == 0 { "-4" } else { "-6" }
}

fn observe() -> Result<BTreeMap<Key, Value>> {
    let mut seen = BTreeMap::new();
    for f in 0..2 {
        for row in iproute2::rows(&["-N", "-j", family(f), "rule", "show"])? {
            let priority = row["priority"].as_u64().unwrap_or(u64::MAX);
            if (32759..32766).contains(&priority)
                && seen.insert(Key::Rule(f, priority as u32), row).is_some()
            {
                return Err(invalid("duplicate priority in WAN rule range"));
            }
        }
        for mut row in iproute2::rows(&["-N", "-j", family(f), "route", "show", "table", "all"])? {
            let Some(table) = row["table"].as_str().and_then(|v| v.parse::<u32>().ok()) else {
                continue;
            };
            if !(TABLE..TABLE + 2).contains(&table) {
                continue;
            }
            // linkdown 是运行状态。它不改变路由的所有者，也不能证明接口已恢复。
            if let Some(flags) = row["flags"].as_array_mut() {
                flags.retain(|v| v != "linkdown")
            }
            if seen.insert(Key::Route(f, table), row).is_some() {
                return Err(invalid("foreign entries in WAN table"));
            }
        }
    }
    Ok(seen)
}

fn change(key: Key, op: &str, e: &Entry) -> Result<()> {
    let (f, obj) = match key {
        Key::Rule(f, _) => (f, "rule"),
        Key::Route(f, _) => (f, "route"),
    };
    let mut args = vec![family(f), obj, op];
    args.extend(e.args.iter().map(String::as_str));
    iproute2::ip(&args)?;
    Ok(())
}

/// nft 操作可与其他使用者共享连接标记，只有可证明保留全部 WAN 位的外部改写才可共存。
fn audit_marks() -> Result<()> {
    let doc: Value = serde_json::from_str(&run(&["/usr/sbin/nft", "-j", "list", "ruleset"], "")?)?;
    let rows = doc["nftables"]
        .as_array()
        .ok_or_else(|| invalid("invalid nft inventory"))?;
    for r in rows.iter().filter_map(|row| row.get("rule")) {
        if r["family"] == "inet" && r["table"] == NAME {
            continue;
        }
        for e in r["expr"]
            .as_array()
            .ok_or_else(|| invalid("invalid nft rule"))?
        {
            let m = &e["mangle"];
            let key = &m["key"];
            if key["ct"]["key"] != "mark" && key["meta"]["key"] != "mark" {
                continue;
            }
            let value = &m["value"];
            let disjoint = ["|", "&", "^"].into_iter().any(|op| {
                let args = &value[op];
                args.get(0) == Some(key)
                    && args.get(1).and_then(Value::as_u64).is_some_and(|v| {
                        if op == "&" {
                            v & u64::from(MASK) == u64::from(MASK)
                        } else {
                            v & u64::from(MASK) == 0
                        }
                    })
            });
            if !disjoint {
                return Err(invalid("external nft rule may overwrite WAN mark bits"));
            }
        }
    }
    for f in 0..2 {
        for row in iproute2::rows(&["-N", "-j", family(f), "rule", "show"])? {
            if (32759..32766).contains(&row["priority"].as_u64().unwrap_or_default()) {
                continue;
            }
            if row.get("fwmark").is_some() {
                let mask = row["fwmask"]
                    .as_str()
                    .and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok())
                    .unwrap_or(u32::MAX);
                if mask & MASK != 0 {
                    return Err(invalid("external policy rule overlaps WAN mark bits"));
                }
            }
            if row["table"]
                .as_str()
                .and_then(|s| s.parse::<u32>().ok())
                .is_some_and(|t| (TABLE..TABLE + 2).contains(&t))
            {
                return Err(invalid("external policy rule references WAN table"));
            }
        }
    }
    Ok(())
}

/// 预检整批之后才允许协调器保存待执行回执。
pub fn verify(plane: &Plane) -> Result<()> {
    plane.validate()?;
    audit_marks()?;
    if plane.node.is_none() && (slot_in_use(0)? || slot_in_use(1)?) {
        return Err(invalid("WAN mark already used by external connections"));
    }
    if current()? != expected(plane)?
        || observe()?
            != entries(plane)
                .into_iter()
                .map(|(k, v)| (k, v.row))
                .collect()
    {
        return Err(invalid(
            "reserved nft table, route or rule differs from ownership record",
        ));
    }
    Ok(())
}

/// 常规提交要求完整前态吻合；部分写入的补偿由 restore 单独处理。
pub fn transition(before: &Plane, after: &Plane) -> Result<()> {
    before.validate()?;
    after.validate()?;
    if before.node.is_none() && after.node.is_none() {
        return Ok(());
    }
    audit_marks()?;
    let old = entries(before);
    let new = entries(after);
    let old_table = expected(before)?;
    let new_table = expected(after)?;
    let table = current()?;
    if table != old_table {
        return Err(invalid("conflict in nft table routeros_wan"));
    }
    let mut seen = observe()?;
    // 验证保留区内所有对象，包括两个目标都没有声明的现场条目。
    for (key, row) in &seen {
        if old.get(key).is_none_or(|e| e.row != *row) {
            return Err(invalid(&format!("external object at {key:?}: {row}")));
        }
    }
    for key in old.keys() {
        if !seen.contains_key(key) {
            return Err(invalid(&format!("owned object missing at {key:?}")));
        }
    }
    for (key, entry) in &new {
        if seen.get(key) == Some(&entry.row) {
            continue;
        }
        if seen.remove(key).is_some() {
            change(*key, "del", &old[key])?
        }
        change(*key, "add", entry)?;
    }
    if table != new_table {
        let mut batch = String::new();
        if table.is_some() {
            batch.push_str("delete table inet routeros_wan\n")
        }
        batch.push_str(&after.batch());
        run(&["/usr/sbin/nft", "-f", "-"], &batch)?;
    }
    for (key, e) in old.iter().rev() {
        if !new.contains_key(key) && seen.contains_key(key) {
            change(*key, "del", e)?
        }
    }
    let want = new.into_iter().map(|(k, v)| (k, v.row)).collect();
    if current()? != new_table || observe()? != want {
        return Err(invalid("dataplane readback mismatch"));
    }
    Ok(())
}

/// 补偿只修改仍等于已登记前态的对象。其余冲突逐项保留，让管理员可在原始现场处理。
pub fn restore(from: &Plane, to: &Plane) -> Result<()> {
    from.validate()?;
    to.validate()?;
    let a = entries(from);
    let b = entries(to);
    let seen = observe()?;
    let mut faults = Vec::new();
    for k in a
        .keys()
        .chain(b.keys())
        .collect::<std::collections::BTreeSet<_>>()
    {
        let current = seen.get(k);
        if current == b.get(k).map(|e| &e.row) {
            continue;
        }
        if (current.is_none() && a.get(k) == b.get(k))
            || (current.is_some() && current != a.get(k).map(|e| &e.row))
        {
            faults.push(format!("external object at {k:?}"));
            continue;
        }
        let op = (|| {
            if let Some(e) = a.get(k).filter(|_| current.is_some()) {
                change(*k, "del", e)?
            }
            if let Some(e) = b.get(k) {
                change(*k, "add", e)?
            }
            Ok::<_, Error>(())
        })();
        if let Err(e) = op {
            faults.push(format!("{k:?}: {e}"))
        }
    }
    let old_table = expected(from)?;
    let new_table = expected(to)?;
    let table = current()?;
    if table != new_table {
        if table == old_table {
            let prefix = if table.is_some() {
                "delete table inet routeros_wan\n"
            } else {
                ""
            };
            run(
                &["/usr/sbin/nft", "-f", "-"],
                &format!("{prefix}{}", to.batch()),
            )?;
        } else {
            faults.push("external change to nft table routeros_wan".into())
        }
    }
    if !faults.is_empty() {
        return Err(invalid(&faults.join(", ")));
    }
    verify(to)
}

/// 未能查询连接跟踪表时不能证明旧标记可释放。两种地址族均须检查。
pub fn slot_in_use(slot: usize) -> Result<bool> {
    let mark = format!("{:#x}/{MASK:#x}", (slot + 1) << 24);
    for family in ["ipv4", "ipv6"] {
        if !run(
            &["/usr/sbin/conntrack", "-L", "-f", family, "--mark", &mark],
            "",
        )?
        .trim()
        .is_empty()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// 运行时按线路检查实际默认路由。接口掉线或内核撤路不会使其他线路的探测失效。
#[cfg(target_os = "linux")]
pub(crate) fn available_paths(plane: &Plane) -> Result<[[bool; 2]; 2]> {
    let installed = entries(plane);
    let mut availability = [[false; 2]; 2];
    let links = iproute2::rows(&["-j", "link", "show"])?;
    let seen = observe()?;
    for (f, available) in availability.iter_mut().enumerate() {
        for (i, up) in available.iter_mut().enumerate() {
            let Some(p) = plane.path(f, i) else { continue };
            let key = Key::Route(f, TABLE + i as u32);
            *up = installed
                .get(&key)
                .is_some_and(|e| seen.get(&key) == Some(&e.row))
                && links.iter().any(|l| {
                    l["ifname"] == p.dev
                        && l["flags"].as_array().is_some_and(|flags| {
                            flags.iter().any(|v| v == "UP") && flags.iter().any(|v| v == "LOWER_UP")
                        })
                });
        }
    }
    Ok(availability)
}

/// 线路健康变化只可替换分类器。已退出选择的线路可以缺路，但任何外部对象仍须保留。
pub(crate) fn update_selection(before: &Plane, after: &Plane, apply: bool) -> Result<()> {
    verify_paths(before, after.exits)?;
    if apply {
        run(
            &["/usr/sbin/nft", "-f", "-"],
            &format!("delete table inet routeros_wan\n{}", after.batch()),
        )?;
        if current()? != expected(after)? {
            return Err(invalid("WAN selection readback mismatch"));
        }
    }
    Ok(())
}

/// 允许指定线路的默认路由因链路故障消失，终止查找规则、分类器和其余受管对象仍须吻合。
pub(crate) fn verify_paths(plane: &Plane, required: [[bool; 2]; 2]) -> Result<()> {
    let mut want = entries(plane);
    let seen = observe()?;
    for (f, exits) in required.iter().enumerate() {
        for (i, enabled) in exits.iter().enumerate() {
            let key = Key::Route(f, TABLE + i as u32);
            if !enabled && !seen.contains_key(&key) {
                want.remove(&key);
            }
        }
    }
    if seen != want.into_iter().map(|(k, v)| (k, v.row)).collect() || current()? != expected(plane)?
    {
        return Err(invalid("WAN selection conflicts with kernel ownership"));
    }
    audit_marks()
}
