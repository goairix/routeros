//! 在调用线程所属的 Linux 网络命名空间执行 iproute2，路径、执行时限与错误处理由路由和接口查询共用。
use serde_json::Value;
use std::{
    io::{Error, Result},
    path::Path,
    process::Command,
};

/// 用独立参数调用系统程序。三秒超时后发送 TERM，再过一秒仍未退出时发送 KILL。
pub(crate) fn ip(args: &[&str]) -> Result<Vec<u8>> {
    if !cfg!(target_os = "linux") {
        return Err(Error::other("iproute2 operations require Linux"));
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

/// 将 ip -j 的行数组原样返回，保留内核和 iproute2 提供的可选属性。
pub(crate) fn rows(args: &[&str]) -> Result<Vec<Value>> {
    Ok(serde_json::from_slice(&ip(args)?)?)
}
