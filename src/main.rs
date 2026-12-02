mod cli;

use routeros::service::{self, FRAME_LIMIT, Request};
use std::{
    env,
    fs::File,
    io::{Error, Read, Result, Write},
    path::Path,
    process::ExitCode,
};

const USAGE: &str = "routeros --state-dir DIR {serve | shell | ha init --config FILE | ha arbiter | ha promote --node ID | ha rejoin --node ID | status [--request-id ID] | wan show | interface show [NAME] | interface address check --file FILE | protocols show {ospf|ospfv3} [DESTINATION] | protocols show bgp neighbor ADDRESS [DESTINATION] | route show | route reconcile | confirm ID [--request-id ID] | commit --file PATH --confirm-within 30s [--request-id ID]}";

/// serve 在本进程管理配置；其他子命令读入参数并联系同一状态目录的服务。
fn run() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [flag, dir, operation, rest @ ..] = args.as_slice() else {
        return Err(Error::other(USAGE));
    };
    if flag != "--state-dir" {
        return Err(Error::other(USAGE));
    }
    let dir = Path::new(dir);
    let (rest, explicit) = match rest {
        [args @ .., flag, id] if flag == "--request-id" => {
            let id = id
                .to_str()
                .filter(|s| routeros::ha::node::valid_request_id(s))
                .ok_or_else(|| Error::other("invalid request ID"))?;
            (args, Some(id.to_owned()))
        }
        other => (other, None),
    };
    if explicit.is_some() && !matches!(operation.to_str(), Some("status" | "commit" | "confirm")) {
        return Err(Error::other(USAGE));
    }
    let req = match (operation.to_str(), rest) {
        (Some("ha"), [init, flag, file]) if init == "init" && flag == "--config" => {
            return routeros::ha::bootstrap::init(dir, Path::new(file));
        }
        (Some("ha"), [action]) if action == "arbiter" => {
            return routeros::ha::bootstrap::serve(dir);
        }
        (Some("ha"), [action, flag, node])
            if (action == "promote" || action == "rejoin") && flag == "--node" =>
        {
            let node = node
                .to_str()
                .ok_or_else(|| Error::other("invalid node ID"))?
                .to_owned();
            // 将管理员看到的任期随请求发送，排队或重放的命令不能隔离后继主机。
            let state = service::call(dir, Request::Status)?;
            let expected = serde_json::from_value(
                state
                    .get("role")
                    .ok_or_else(|| Error::other("HA arbiter required"))?
                    .clone(),
            )?;
            if action == "promote" {
                Request::Promote { node, expected }
            } else {
                Request::Rejoin { node, expected }
            }
        }
        (Some("shell"), []) => return cli::shell(dir),
        (Some("serve"), []) => return service::serve(dir),
        (Some("wan"), [op]) if op == "show" => Request::WanShow,
        (Some("status"), []) => Request::Status,
        (Some("interface"), [address, check, flag, path])
            if address == "address" && check == "check" && flag == "--file" =>
        {
            Request::AddressCheck {
                config: read_config(Path::new(path))?,
            }
        }
        (Some("interface"), [action]) if action == "show" => Request::InterfaceShow { name: None },
        (Some("interface"), [action, name]) if action == "show" => Request::InterfaceShow {
            name: Some(
                name.to_str()
                    .ok_or_else(|| Error::other("invalid interface name"))?
                    .to_owned(),
            ),
        },
        (Some("protocols"), [action, f, n, peer, tail @ ..])
            if action == "show" && f == "bgp" && n == "neighbor" && tail.len() <= 1 =>
        {
            Request::BgpShow {
                peer: peer
                    .to_str()
                    .unwrap_or_default()
                    .parse()
                    .map_err(Error::other)?,
                destination: tail
                    .first()
                    .map(|d| d.to_str().unwrap_or_default().parse())
                    .transpose()
                    .map_err(Error::other)?,
            }
        }
        (Some("protocols"), [action, f, tail @ ..]) if action == "show" && tail.len() <= 1 => {
            Request::OspfShow {
                family: routeros::protocols::ospf::Family::parse(f.to_str().unwrap_or_default())?,
                destination: tail
                    .first()
                    .map(|s| s.to_str().unwrap_or_default().parse())
                    .transpose()
                    .map_err(Error::other)?,
            }
        }
        (Some("route"), [action]) if action == "show" => Request::RouteShow,
        (Some("route"), [action]) if action == "reconcile" => Request::Reconcile,
        (Some("confirm"), [id]) => Request::Confirm {
            id: id
                .to_str()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| Error::other("expected numeric change ID"))?,
        },
        (Some("commit"), [file, path, window, seconds])
            if file == "--file" && window == "--confirm-within" =>
        {
            let seconds = parse_seconds(seconds.to_str().unwrap_or_default())?;
            Request::Commit {
                config: read_config(Path::new(path))?,
                seconds,
            }
        }
        _ => return Err(Error::other(USAGE)),
    };
    println!("{}", call_cli(dir, req, explicit)?);
    Ok(())
}

/// 文件预检与提交遵守同一容量及 JSON 解析约定。
fn read_config(path: &Path) -> Result<routeros::transaction::Config> {
    let mut buf = Vec::new();
    File::open(path)?
        .take((FRAME_LIMIT + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > FRAME_LIMIT {
        return Err(Error::other("config exceeds 1 MiB"));
    }
    Ok(serde_json::from_slice(&buf)?)
}

/// 文件提交和交互提交都要求显式给出以秒为单位的正数期限。
fn parse_seconds(value: &str) -> Result<u64> {
    value
        .strip_suffix('s')
        .and_then(|s| s.parse().ok())
        .filter(|s| *s > 0)
        .ok_or_else(|| Error::other("expected positive integer seconds, e.g. 30s"))
}

/// HA 写操作先报告可跨会话查询的请求标识，再把请求交给节点。
fn call_cli(dir: &Path, req: Request, explicit: Option<String>) -> Result<serde_json::Value> {
    let req = match req {
        Request::Status if explicit.is_some() => Request::Lookup {
            request: explicit.unwrap(),
        },
        Request::Commit { .. } | Request::CommitRoutes { .. } | Request::Confirm { .. }
            if explicit.is_some() || routeros::ha::bootstrap::candidate_node(dir)? =>
        {
            use ring::rand::{SecureRandom, SystemRandom};
            let id = match explicit {
                Some(v) => v,
                None => {
                    let mut bytes = [0u8; 16];
                    SystemRandom::new()
                        .fill(&mut bytes)
                        .map_err(|_| Error::other("cannot generate request ID"))?;
                    bytes.iter().map(|b| format!("{b:02x}")).collect()
                }
            };
            let mut stderr = std::io::stderr().lock();
            writeln!(stderr, "request-id {id}")?;
            stderr.flush()?;
            match req {
                Request::Commit { config, seconds } => Request::HaCommit {
                    request: id,
                    config,
                    seconds,
                },
                Request::CommitRoutes { draft, seconds, .. } => Request::CommitRoutes {
                    draft,
                    seconds,
                    request: Some(id),
                },
                Request::Confirm { id: version } => Request::HaConfirm {
                    request: id,
                    id: version,
                },
                _ => unreachable!(),
            }
        }
        r => r,
    };
    service::call(dir, req)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("routeros: {e}");
            ExitCode::FAILURE
        }
    }
}
