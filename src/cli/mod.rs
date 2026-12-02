//! VyOS 风格的路由与接口地址编辑终端。每个 shell 在内存中保存自己的配置基线和草稿。
//! 交互终端按当前模式补全命令，管道按完整命令逐行执行。
//! 运行态查询与提交走 Unix socket。服务端负责核对版本、任期和内核所有权，并执行限时回滚。

mod bgp;
mod completion;
mod ospf;
mod wan;

use crate::{call_cli, parse_seconds};
use completion::{Commands, SET_DIRECT, SET_VIA};
use routeros::{
    interfaces::address::{Address, Intent},
    routes::Route,
    service::{self, EditBase, Request, RouteDraft},
};
use rustyline::{CompletionType, Config, Editor, error::ReadlineError, history::DefaultHistory};
use std::{
    collections::BTreeMap,
    io::{self, Error, IsTerminal, Result, Write},
    path::Path,
};

use routeros::protocols::ospf::{Family, Nodes};
type Routes = BTreeMap<(String, u32), Route>;

/// original 始终代表开始编辑或上次成功提交时看到的版本，用于生成可审阅的差异。
struct Draft {
    base: EditBase,
    wan: wan::Lines,
    original_wan: wan::Lines,
    original_bgp: routeros::protocols::bgp::Nodes,
    bgp: routeros::protocols::bgp::Nodes,
    original_protocols: Nodes,
    protocols: Nodes,
    original: Routes,
    current: Routes,
    original_addresses: Intent,
    addresses: Intent,
}

impl Draft {
    fn open(dir: &Path) -> Result<Self> {
        let draft: RouteDraft = serde_json::from_value(service::call(dir, Request::EditWan)?)?;
        let original: Routes = draft
            .routes
            .into_iter()
            .map(|r| ((r.destination.clone(), r.metric), r))
            .collect();
        let mut addresses = draft.addresses.unwrap_or_default();
        addresses.canonicalize();
        let mut snapshot = draft
            .protocols
            .map(|mut p| p["nodes"].take())
            .unwrap_or_else(|| serde_json::json!({}));
        let bgp = bgp::take(&mut snapshot)?;
        let mut protocols: Nodes = serde_json::from_value(snapshot)?;
        protocols.retain(|_, m| !m.is_empty());
        let wan = wan::lines(draft.wan, draft.base.role.is_some())?;
        Ok(Self {
            original_wan: wan.clone(),
            wan,
            original_bgp: bgp.clone(),
            bgp,
            original_protocols: protocols.clone(),
            protocols,
            original_addresses: addresses.clone(),
            addresses,
            base: draft.base,
            current: original.clone(),
            original,
        })
    }

    fn changed(&self) -> bool {
        self.original_wan != self.wan
            || self.original_bgp != self.bgp
            || self.original_protocols != self.protocols
            || self.original != self.current
            || self.original_addresses != self.addresses
    }
    /// 只在合法的配置路径上改草稿；最终归属和冲突由服务端以当前部署再次校验。
    fn edit_address(&mut self, set: bool, path: &[&str]) -> Result<()> {
        let ha = self.base.role.is_some();
        let (node, dev, cidr) = match path {
            ["interfaces", dev, "address", ip] if !ha => (Some("local"), *dev, *ip),
            ["nodes", id, "interfaces", dev, "address", ip] if ha => (Some(*id), *dev, *ip),
            ["ha", "virtual-address", ip, "dev", dev] if ha => (None, *dev, *ip),
            _ => return Err(Error::other("地址路径与部署模式不符，输入 set ? 查看语法")),
        };
        let a = Address {
            dev: dev.into(),
            cidr: cidr.parse()?,
        };
        routeros::interfaces::address::validate_device(dev)?;
        let mut next = self.addresses.clone();
        let entries = match node {
            Some(n) => next.nodes.entry(n.into()).or_default(),
            None => &mut next.vip,
        };
        if set {
            if !entries.contains(&a) {
                entries.push(a);
            }
        } else {
            let pos = entries
                .iter()
                .position(|v| *v == a)
                .ok_or_else(|| Error::other("草稿中没有这个受管地址"))?;
            entries.remove(pos);
        }
        next.canonicalize();
        self.addresses = next;
        Ok(())
    }
    /// 替换同键的出口、下一跳时分别展示旧、新两行，其他 metric 的条目独立比较。
    fn compare(&self, out: &mut impl Write) -> Result<()> {
        if !self.changed() {
            return writeln!(out, "没有未提交的变更");
        }
        let mut old = ospf::lines(&self.original_protocols, self.base.role.is_some());
        let mut new = ospf::lines(&self.protocols, self.base.role.is_some());
        old.extend(bgp::lines(&self.original_bgp, self.base.role.is_some()));
        new.extend(bgp::lines(&self.bgp, self.base.role.is_some()));
        old.extend(
            self.original_wan
                .iter()
                .map(|l| format!("set {}", l.join(" "))),
        );
        new.extend(self.wan.iter().map(|l| format!("set {}", l.join(" "))));
        for row in old.difference(&new) {
            writeln!(out, "- {row}")?;
        }
        for row in new.difference(&old) {
            writeln!(out, "+ {row}")?;
        }
        for (sign, from, to) in [
            ("-", &self.original, &self.current),
            ("+", &self.current, &self.original),
        ] {
            for (key, r) in from {
                if to.get(key) != Some(r) {
                    write!(
                        out,
                        "{sign} set routing static {} metric {}",
                        r.destination, r.metric
                    )?;
                    if let Some(ip) = r.via {
                        write!(out, " via {ip}")?;
                    }
                    writeln!(out, " dev {}", r.dev.escape_debug())?;
                }
            }
        }
        for (sign, from, to) in [
            ("-", &self.original_addresses, &self.addresses),
            ("+", &self.addresses, &self.original_addresses),
        ] {
            for (node, entries) in &from.nodes {
                for a in entries
                    .iter()
                    .filter(|a| !to.node_addresses(node).contains(a))
                {
                    write!(out, "{sign} set ")?;
                    if self.base.role.is_some() {
                        write!(out, "nodes {} ", node.escape_debug())?;
                    }
                    writeln!(
                        out,
                        "interfaces {} address {}",
                        a.dev.escape_debug(),
                        a.cidr
                    )?;
                }
            }
            for a in from.vip.iter().filter(|a| !to.vip.contains(a)) {
                writeln!(
                    out,
                    "{sign} set ha virtual-address {} dev {}",
                    a.cidr,
                    a.dev.escape_debug()
                )?;
            }
        }
        Ok(())
    }

    fn commit(&mut self, dir: &Path, window: &str, out: &mut impl Write) -> Result<()> {
        let seconds = parse_seconds(window)?;
        if !self.changed() {
            return Err(Error::other("没有未提交的变更"));
        }
        let mut changes =
            routeros::protocols::ospf::patch(&self.original_protocols, &self.protocols);
        bgp::patch(&self.original_bgp, &self.bgp, &mut changes)?;
        let draft = RouteDraft {
            wan: (self.wan != self.original_wan)
                .then(|| wan::envelope(&self.wan))
                .transpose()?,
            base: self.base.clone(),
            protocols: (self.protocols != self.original_protocols || self.bgp != self.original_bgp)
                .then_some(changes),
            addresses: (self.original_addresses != self.addresses).then(|| self.addresses.clone()),
            routes: self.current.values().cloned().collect(),
        };
        let reply = call_cli(
            dir,
            Request::CommitRoutes {
                draft,
                seconds,
                request: None,
            },
            None,
        )?;
        let id = reply["pending_id"]
            .as_u64()
            .ok_or_else(|| Error::other("missing pending version; check status"))?;
        let deadline = reply["deadline_ms"]
            .as_u64()
            .ok_or_else(|| Error::other("missing deadline; check status"))?;
        // 若本次变更超时，后续编辑仍绑定该版本，服务会要求重新读取已回滚的基线。
        self.base.version = id;
        self.original_wan.clone_from(&self.wan);
        self.original_bgp.clone_from(&self.bgp);
        self.original_protocols.clone_from(&self.protocols);
        self.original.clone_from(&self.current);
        self.original_addresses.clone_from(&self.addresses);
        writeln!(out, "待确认版本 {id}，截止时间 {deadline}（Unix 毫秒）")
    }
}

/// 终端内可修正输入错误；脚本遇错立即退出，避免误提交前面输入的部分草稿。
pub(super) fn shell(dir: &Path) -> Result<()> {
    let stdin = io::stdin();
    let interactive = stdin.is_terminal();
    let mut out = io::stdout();
    let mut editor = if interactive && out.is_terminal() {
        let config = Config::builder()
            .completion_type(CompletionType::List)
            .completion_show_all_if_ambiguous(true)
            .build();
        Some(Editor::<Commands, DefaultHistory>::with_config(config).map_err(Error::other)?)
    } else {
        None
    };
    let mut draft = None;
    let mut line = String::new();
    loop {
        let prompt = if draft.is_some() {
            "router(config)> "
        } else {
            "router> "
        };
        out.flush()?;
        if let Some(editor) = &mut editor {
            editor.set_helper(Some(Commands::for_mode(draft.is_some())));
            line = match editor.readline(prompt) {
                Ok(line) => line,
                Err(ReadlineError::Eof) => return Ok(()),
                // Ctrl-C 取消当前输入；此前逐条编辑的草稿仍属于这个会话。
                Err(ReadlineError::Interrupted) => continue,
                Err(err) => return Err(Error::other(err)),
            };
        } else {
            if interactive {
                write!(out, "{prompt}")?;
                out.flush()?;
            }
            line.clear();
            if stdin.read_line(&mut line)? == 0 {
                return Ok(());
            }
        }
        let words: Vec<_> = line.split_whitespace().collect();
        match command(dir, &mut draft, &words, &mut out) {
            Ok(true) => return Ok(()),
            Err(e) if interactive => eprintln!("routeros: {e}"),
            Err(e) => return Err(e),
            Ok(false) => {}
        }
    }
}

fn command(
    dir: &Path,
    draft: &mut Option<Draft>,
    words: &[&str],
    out: &mut impl Write,
) -> Result<bool> {
    if let [prefix @ .., "?"] = words {
        Commands::for_mode(draft.is_some()).help(prefix, out)?;
        return Ok(false);
    }
    match words {
        [] => {}
        ["exit"] => {
            if draft.as_ref().is_some_and(Draft::changed) {
                return Err(Error::other("草稿有未提交的变更，请先 commit 或 discard"));
            }
            return Ok(draft.take().is_none());
        }
        ["configure"] if draft.is_none() => *draft = Some(Draft::open(dir)?),
        ["confirm", id] => {
            let id = id
                .parse()
                .map_err(|_| Error::other("expected numeric change ID"))?;
            let reply = call_cli(dir, Request::Confirm { id }, None)?;
            writeln!(out, "{reply}")?;
        }
        ["show", args @ ..] if draft.is_none() => show(dir, args, out)?,
        ["run", "show", args @ ..] if draft.is_some() => show(dir, args, out)?,
        _ => {
            let d = draft
                .as_mut()
                .ok_or_else(|| Error::other("输入 ? 查看操作命令，输入 configure 编辑路由"))?;
            match words {
                [
                    "set",
                    "routing",
                    "static",
                    destination,
                    "metric",
                    metric,
                    path @ ..,
                ] => {
                    let (via, dev) = match path {
                        ["dev", dev] => (None, *dev),
                        ["via", ip, "dev", dev] => (Some(ip.parse().map_err(Error::other)?), *dev),
                        _ => return Err(Error::other(format!("{SET_DIRECT}\n{SET_VIA}"))),
                    };
                    let mut r = Route {
                        destination: destination.to_string(),
                        metric: metric.parse().map_err(Error::other)?,
                        via,
                        dev: dev.to_owned(),
                    };
                    r.normalize()?;
                    d.current.insert((r.destination.clone(), r.metric), r);
                }
                ["delete", "routing", "static", dst, "metric", metric] => {
                    let key = Route::canonical_key(dst, metric.parse().map_err(Error::other)?)?;
                    if d.current.remove(&key).is_none() {
                        return Err(Error::other("草稿中没有这条受管路由"));
                    }
                }
                [verb @ ("set" | "delete"), path @ ..]
                    if matches!(path, ["wan", ..] | ["nodes", _, "wan", ..]) =>
                {
                    wan::edit(&mut d.wan, *verb == "set", path, d.base.role.is_some())?
                }
                [verb @ ("set" | "delete"), path @ ..]
                    if matches!(
                        path,
                        ["protocols", "bgp", ..] | ["nodes", _, "protocols", "bgp", ..]
                    ) =>
                {
                    bgp::edit(&mut d.bgp, d.base.role.is_some(), *verb == "set", path)?
                }
                [verb @ ("set" | "delete"), path @ ..]
                    if matches!(path, ["protocols", ..] | ["nodes", _, "protocols", ..]) =>
                {
                    ospf::edit(
                        &mut d.protocols,
                        d.base.role.is_some(),
                        *verb == "set",
                        path,
                    )?
                }
                [op @ ("set" | "delete"), path @ ..]
                    if matches!(path.first(), Some(&("interfaces" | "nodes" | "ha"))) =>
                {
                    d.edit_address(*op == "set", path)?
                }
                ["compare"] => d.compare(out)?,
                ["discard"] => *d = Draft::open(dir)?,
                ["commit", "--confirm-within", window] => d.commit(dir, window, out)?,
                _ => return Err(Error::other("输入 ? 查看配置命令")),
            }
        }
    }
    Ok(false)
}

/// 内核实况、节点角色和历史事务由原有的服务查询返回，避免从草稿推断运行状态。
fn show(dir: &Path, args: &[&str], out: &mut impl Write) -> Result<()> {
    let req = match args {
        ["wan"] => Request::WanShow,
        ["interfaces"] => Request::InterfaceShow { name: None },
        ["interfaces", name] => Request::InterfaceShow {
            name: Some((*name).to_owned()),
        },
        ["protocols", "bgp", "neighbor", peer, tail @ ..] if tail.len() <= 1 => Request::BgpShow {
            peer: peer.parse().map_err(Error::other)?,
            destination: tail
                .first()
                .map(|d| d.parse())
                .transpose()
                .map_err(Error::other)?,
        },
        ["protocols", f, rest @ ..] if rest.len() <= 1 => Request::OspfShow {
            family: Family::parse(f)?,
            destination: rest
                .first()
                .map(|s| s.parse())
                .transpose()
                .map_err(Error::other)?,
        },
        ["route"] => Request::RouteShow,
        ["status" | "ha"] => Request::Status,
        ["transaction", "--request-id", id] if routeros::ha::node::valid_request_id(id) => {
            Request::Lookup {
                request: id.to_string(),
            }
        }
        _ => return Err(Error::other("输入 show ? 查看查询命令")),
    };
    let reply = service::call(dir, req)?;
    if args == ["ha"] && reply["mode"] != "ha" {
        return Err(Error::other("当前服务是单机模式"));
    }
    writeln!(out, "{}", serde_json::to_string_pretty(&reply)?)
}
