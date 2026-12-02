//! Linux 路由适配。所有命令仅使用固定的系统程序和独立参数。
use super::{Backend, Installed, Route};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Error, Result},
    path::Path,
    process::Command,
};

/// 观察与修改都发生在管理进程所在的网络命名空间。
pub struct Linux;

fn ip(args: &[&str]) -> Result<Vec<u8>> {
    if !cfg!(target_os = "linux") {
        return Err(Error::other("route operations require Linux"));
    }
    let path = ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .ok_or_else(|| Error::other("iproute2 is required"))?;
    let out = Command::new("/usr/bin/timeout")
        .args(["-k", "1", "3", path])
        .args(args)
        .env("LC_ALL", "C")
        .output()?;
    if !out.status.success() {
        return Err(Error::other(format!(
            "ip {}: {} {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

fn rows(args: &[&str]) -> Result<Vec<Value>> {
    Ok(serde_json::from_slice(&ip(args)?)?)
}
fn family(r: &Route) -> &'static str {
    if r.v6() { "-6" } else { "-4" }
}
fn num(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.parse().ok())
}

/// 把 ip 的 default、主机路由和省略的 IPv4 metric 映射到配置键。
fn same_key(row: &Value, r: &Route) -> bool {
    let Some(dst) = row["dst"].as_str() else {
        return false;
    };
    let dest = match dst {
        "default" if r.v6() => "::/0".into(),
        "default" => "0.0.0.0/0".into(),
        s if !s.contains('/') => format!("{s}/{}", if r.v6() { 128 } else { 32 }),
        s => s.into(),
    };
    dest == r.destination && row.get("metric").map_or(Some(0), num) == Some(r.metric as u64)
}

/// 只认可本系统会安装的属性；扩展属性、多路径和非静态来源保留现场。
pub fn matches(row: &Value, r: &Route) -> bool {
    let Some(obj) = row.as_object() else {
        return false;
    };
    let expected_scope = if !r.v6() && r.via.is_none() { 253 } else { 0 };
    let scope = match row.get("scope").and_then(Value::as_str) {
        Some("link") => Some(253),
        Some("global" | "universe") => Some(0),
        _ => row.get("scope").map_or(Some(0), num),
    };
    same_key(row, r)
        && scope == Some(expected_scope)
        && (row["protocol"] == "static" || num(&row["protocol"]) == Some(4))
        && (row.get("table").is_none() || row["table"] == "main" || num(&row["table"]) == Some(254))
        && (row.get("type").is_none() || row["type"] == "unicast" || num(&row["type"]) == Some(1))
        && row["dev"].as_str() == Some(&r.dev)
        && row["gateway"].as_str() == r.via.map(|v| v.to_string()).as_deref()
        // linkdown 由内核根据端口载波设置，隔离备机时会变化；其他标志可能改变路径语义。
        && row.get("flags").is_none_or(|v| {
            v.as_array()
                .is_some_and(|flags| flags.iter().all(|f| f == "linkdown"))
        })
        && row
            .get("pref")
            .is_none_or(|v| v == "medium" || num(v) == Some(0))
        && obj.keys().all(|k| {
            matches!(
                k.as_str(),
                "dst"
                    | "metric"
                    | "table"
                    | "type"
                    | "scope"
                    | "protocol"
                    | "dev"
                    | "gateway"
                    | "flags"
                    | "pref"
            )
        })
}

impl Backend for Linux {
    fn identify(&self, r: &Route) -> Result<Installed> {
        let links = rows(&["-j", "link", "show", "dev", &r.dev])?;
        let link = links
            .first()
            .ok_or_else(|| Error::other("interface missing"))?;
        Ok(Installed {
            route: r.clone(),
            ifindex: link["ifindex"]
                .as_u64()
                .and_then(|i| i.try_into().ok())
                .ok_or_else(|| Error::other("missing interface index"))?,
            device: fs::canonicalize(Path::new("/sys/class/net").join(&r.dev).join("device"))
                .ok()
                .map(|p| p.display().to_string()),
            address: link["address"]
                .as_str()
                .ok_or_else(|| Error::other("missing interface address"))?
                .into(),
        })
    }
    fn entries(&self, r: &Route) -> Result<Vec<Value>> {
        Ok(rows(&[
            "-j",
            "-N",
            family(r),
            "route",
            "show",
            "table",
            "main",
            "exact",
            &r.destination,
        ])?
        .into_iter()
        .filter(|v| same_key(v, r))
        .collect())
    }
    fn change(&self, i: &Installed, add: bool) -> Result<()> {
        self.change_checked(i, add, || Ok(()))
    }
}
impl Linux {
    /// 路由与出口身份核验后、发出内核写入前，再检查 HA 任期和时间预算。
    pub(crate) fn change_checked(
        &self,
        i: &Installed,
        add: bool,
        permit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let r = &i.route;
        if self.identify(r)? != *i {
            return Err(Error::other("interface identity changed"));
        }
        let entries = self.entries(r)?;
        let expected = if add {
            entries.is_empty()
        } else {
            entries.len() == 1 && matches(&entries[0], r)
        };
        if !expected {
            return Err(Error::other("kernel route changed before write"));
        }
        let metric = r.metric.to_string();
        let via = r.via.map(|v| v.to_string());
        let mut args = vec![
            family(r),
            "route",
            if add { "add" } else { "del" },
            &r.destination,
            "table",
            "main",
            "proto",
            "static",
            "metric",
            &metric,
            "dev",
            &r.dev,
        ];
        if let Some(v) = via.as_deref() {
            args.extend(["via", v])
        }
        permit()?;
        ip(&args)?;
        Ok(())
    }
}

/// 跨启动恢复要等待接口已启用，避免在尚未就绪的硬件上留下半套配置。
pub fn interface_ready(dev: &str) -> Result<bool> {
    let links = rows(&["-j", "link", "show", "dev", dev])?;
    Ok(links
        .first()
        .and_then(|v| v["flags"].as_array())
        .is_some_and(|flags| flags.iter().any(|v| v == "UP")))
}

/// 展示全表原始属性，同时附上地址族和可核对的受管状态。
pub fn show(owned: &[Installed]) -> Result<Vec<Value>> {
    let mut output = Vec::new();
    for (fam, name) in [("-4", "ipv4"), ("-6", "ipv6")] {
        for mut row in rows(&["-j", "-N", fam, "route", "show", "table", "all"])? {
            let managed = owned
                .iter()
                .filter(|i| i.route.v6() == (fam == "-6") && matches(&row, &i.route))
                .any(|i| Linux.identify(&i.route).is_ok_and(|actual| actual == *i));
            if let Some(fields) = row.as_object_mut() {
                fields.entry("table").or_insert(json!(254));
                fields.entry("type").or_insert(json!("unicast"));
                if fam == "-4" {
                    fields.entry("metric").or_insert(json!(0));
                }
            }
            output.push(json!({"family":name,"managed":managed,"route":row}));
        }
    }
    Ok(output)
}

/// 启动与命名空间标识防止把旧快照的恢复动作应用到另一个网络。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Context {
    pub boot: String,
    pub netns: String,
    /// 系统默认网络中的稳定主机身份；无可靠标识时只允许同次启动恢复。
    pub system: Option<String>,
}
impl Context {
    pub fn same_deployment_after_reboot(&self, new: &Self) -> bool {
        self.boot != new.boot && self.system.is_some() && self.system == new.system
    }
}
pub fn context() -> Result<Context> {
    if !cfg!(target_os = "linux") {
        return Err(Error::other("route operations require Linux"));
    }
    let ns = fs::read_link("/proc/thread-self/ns/net")?;
    let system = if fs::read_link("/proc/1/ns/net").is_ok_and(|n| n == ns)
        && fs::read_to_string("/proc/1/comm").is_ok_and(|v| v.trim() == "systemd")
    {
        fs::read_to_string("/etc/machine-id")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| {
                s.len() == 32
                    && s.bytes().all(|c| c.is_ascii_hexdigit())
                    && s.bytes().any(|c| c != b'0')
            })
    } else {
        None
    };
    Ok(Context {
        netns: ns.display().to_string(),
        boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .into(),
        system,
    })
}

/// Linux 的抽象 Unix socket 在网络命名空间内唯一，生命周期跟随监听句柄。
#[cfg(target_os = "linux")]
pub fn writer_lock() -> Result<std::os::unix::net::UnixListener> {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixListener},
    };
    UnixListener::bind_addr(&SocketAddr::from_abstract_name(
        b"routeros.main-table.writer",
    )?)
}
#[cfg(not(target_os = "linux"))]
pub fn writer_lock() -> Result<std::os::unix::net::UnixListener> {
    Err(Error::other("route operations require Linux"))
}
