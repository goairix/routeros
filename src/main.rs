use routeros::service::{self, FRAME_LIMIT, Request};
use std::{
    env,
    fs::File,
    io::{Error, Read, Result},
    path::Path,
    process::ExitCode,
};

const USAGE: &str = "routeros --state-dir DIR {serve | ha init --config FILE | ha arbiter | ha promote --node ID | ha rejoin --node ID | status | route show | route reconcile | confirm ID | commit --file PATH --confirm-within 30s}";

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
        (Some("serve"), []) => return service::serve(dir),
        (Some("status"), []) => Request::Status,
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
            let seconds = seconds
                .to_str()
                .and_then(|s| s.strip_suffix('s'))
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| Error::other("expected positive integer seconds, e.g. 30s"))?;
            let mut buf = Vec::new();
            File::open(path)?
                .take((FRAME_LIMIT + 1) as u64)
                .read_to_end(&mut buf)?;
            if buf.len() > FRAME_LIMIT {
                return Err(Error::other("config exceeds 1 MiB"));
            }
            Request::Commit {
                config: serde_json::from_slice(&buf)?,
                seconds,
            }
        }
        _ => return Err(Error::other(USAGE)),
    };
    println!("{}", service::call(dir, req)?);
    Ok(())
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
