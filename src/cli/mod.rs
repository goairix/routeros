//! VyOS 风格的静态路由编辑终端。每个 shell 在内存中保存自己的配置基线和草稿。
//! 运行态查询与提交走 Unix socket。服务端负责核对版本、任期和内核所有权，并执行限时回滚。

use crate::{call_cli, parse_seconds};
use routeros::{
    routes::Route,
    service::{self, EditBase, Request, RouteDraft},
};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, Error, IsTerminal, Result, Write},
    path::Path,
};

type Routes = BTreeMap<(String, u32), Route>;

/// original 始终代表开始编辑或上次成功提交时看到的版本，用于生成可审阅的差异。
struct Draft {
    base: EditBase,
    original: Routes,
    current: Routes,
}

impl Draft {
    fn open(dir: &Path) -> Result<Self> {
        let draft: RouteDraft = serde_json::from_value(service::call(dir, Request::EditRoutes)?)?;
        let original: Routes = draft
            .routes
            .into_iter()
            .map(|r| ((r.destination.clone(), r.metric), r))
            .collect();
        Ok(Self {
            base: draft.base,
            current: original.clone(),
            original,
        })
    }

    /// 替换同键的出口、下一跳时分别展示旧、新两行，其他 metric 的条目独立比较。
    fn compare(&self, out: &mut impl Write) -> Result<()> {
        if self.original == self.current {
            return writeln!(out, "没有未提交的变更");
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
        Ok(())
    }

    fn commit(&mut self, dir: &Path, window: &str, out: &mut impl Write) -> Result<()> {
        let seconds = parse_seconds(window)?;
        if self.current == self.original {
            return Err(Error::other("没有未提交的变更"));
        }
        let draft = RouteDraft {
            base: self.base.clone(),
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
        self.original.clone_from(&self.current);
        writeln!(out, "待确认版本 {id}，截止时间 {deadline}（Unix 毫秒）")
    }
}

const OPERATIONS: &[&str] = &[
    "configure",
    "show route",
    "show status",
    "show ha",
    "show transaction --request-id ID",
    "confirm ID",
    "exit",
];
const SET_ROUTE: &str = "set routing static PREFIX metric N [via ADDRESS] dev INTERFACE";
const CONFIGURATION: &[&str] = &[
    SET_ROUTE,
    "delete routing static PREFIX metric N",
    "compare",
    "commit --confirm-within 30s",
    "confirm ID",
    "discard",
    "run show route",
    "run show status",
    "run show ha",
    "run show transaction --request-id ID",
    "exit",
];

/// 终端内可修正输入错误；脚本遇错立即退出，避免误提交前面输入的部分草稿。
pub(super) fn shell(dir: &Path) -> Result<()> {
    let stdin = io::stdin();
    let interactive = stdin.is_terminal();
    let mut input = stdin.lock();
    let mut out = io::stdout().lock();
    let mut draft = None;
    let mut line = String::new();
    loop {
        if interactive {
            write!(
                out,
                "{}",
                if draft.is_some() {
                    "router(config)> "
                } else {
                    "router> "
                }
            )?;
        }
        out.flush()?;
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Ok(());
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
        let commands = if draft.is_some() {
            CONFIGURATION
        } else {
            OPERATIONS
        };
        // 命令路径匹配后允许已填写的参数，例如输入目的前缀后仍可查看 metric 和出口语法。
        let mut found = false;
        for syntax in commands {
            let mut path = syntax
                .split_whitespace()
                .take_while(|s| !s.starts_with(char::is_uppercase));
            if prefix
                .iter()
                .all(|word| path.next().is_none_or(|part| part == *word))
            {
                writeln!(out, "{syntax}")?;
                found = true;
            }
        }
        if !found {
            return Err(Error::other("未知命令路径，输入 ? 列出当前模式的命令"));
        }
        return Ok(false);
    }
    match words {
        [] => {}
        ["exit"] => {
            if draft.as_ref().is_some_and(|d| d.original != d.current) {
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
                        _ => return Err(Error::other(SET_ROUTE)),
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
