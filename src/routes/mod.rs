//! 管理 Linux 主路由表中的 IPv4 和 IPv6 静态路由，负责配置校验、内核写入和失败恢复。
//!
//! 配置服务通过 [`desired`] 计算期望的受管集合。省略 `routes` 会沿用已有集合，
//! 显式空数组表示清空，非空数组给出完整集合。主表中以规范化的目的前缀和 metric 判断键冲突。
//!
//! [`linux::Linux`] 实现 [`Backend`]，在当前网络命名空间通过 iproute2 查询和修改路由。
//! [`recovery::prepare`] 在写入前核对整批变更；同键已被外部路由占用时拒绝整批。
//! [`recovery::rollback`] 按日志逐项核对内核条目和 [`Installed`] 记录的接口身份，
//! 保留外部改写的条目并记录冲突，继续恢复其余可安全处理的条目。单机服务与 HA 节点共享
//! 这份逐键日志；HA 协调器提供仲裁版本、每次写入的许可和本机持久化回调。

use crate::transaction::Config;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::{Error, Result},
    net::IpAddr,
};

/// 单路径静态路由；metric 是同一目的前缀内的优先级。
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub destination: String,
    pub dev: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<IpAddr>,
    pub metric: u32,
}

impl Route {
    /// 主表内保守地按规范前缀和 metric 判断冲突，地址族由前缀携带。
    pub fn key(&self) -> (&str, u32) {
        (&self.destination, self.metric)
    }
    pub fn v6(&self) -> bool {
        self.destination.contains(':')
    }

    /// 将输入的前缀与优先级转换为内核路由键，供编辑和删除使用。
    pub fn canonical_key(destination: &str, metric: u32) -> Result<(String, u32)> {
        let (addr, len) = destination
            .split_once('/')
            .ok_or_else(|| Error::other("destination requires CIDR length"))?;
        let addr: IpAddr = addr.parse().map_err(Error::other)?;
        let len: u32 = len.parse().map_err(Error::other)?;
        let (bits, n) = match addr {
            IpAddr::V4(a) => (32, u32::from(a) as u128),
            IpAddr::V6(a) => (128, u128::from(a)),
        };
        if len > bits || n & (u128::MAX.checked_shr(128 - (bits - len)).unwrap_or(0)) != 0 {
            return Err(Error::other("invalid network address or prefix length"));
        }
        // Linux 把 IPv6 的零优先级转换为默认值 1024。
        let metric = if addr.is_ipv6() && metric == 0 {
            1024
        } else {
            metric
        };
        Ok((format!("{addr}/{len}"), metric))
    }

    /// 核对接口、下一跳地址族及目的前缀，成功后使用规范化的路由键。
    pub fn normalize(&mut self) -> Result<()> {
        let (destination, metric) = Self::canonical_key(&self.destination, self.metric)?;
        if self.dev.is_empty()
            || self.dev.len() > 15
            || self.dev.contains(['/', ':', '\0'])
            || self.dev.chars().any(char::is_whitespace)
        {
            return Err(Error::other("invalid interface name"));
        }
        if self.via.is_some_and(|v| v.is_ipv6() != self.v6()) {
            return Err(Error::other("gateway and destination families differ"));
        }
        self.destination = destination;
        self.metric = metric;
        Ok(())
    }
}

/// 缺省继承受管集合；旧配置中的任意 JSON 不用于推断所有权。
pub fn desired(config: &Config, owned: &[Route]) -> Result<Vec<Route>> {
    let Some(raw) = config.get("routes") else {
        return Ok(owned.to_vec());
    };
    let mut routes: Vec<Route> = serde_json::from_str(raw.get())?;
    normalize_routes(&mut routes)?;
    Ok(routes)
}

/// 规范化逐条路由并拒绝重复键，保留调用方提交顺序。
pub(crate) fn normalize_routes(routes: &mut [Route]) -> Result<()> {
    let mut keys = BTreeSet::new();
    for r in routes {
        r.normalize()?;
        if !keys.insert((r.destination.clone(), r.metric)) {
            return Err(Error::other("duplicate route key"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(s: &str) -> Result<Vec<Route>> {
        desired(&serde_json::from_str(s)?, &[])
    }
    #[test]
    fn routes_validate_and_inherit() {
        let routes=parse(r#"{"routes":[{"destination":"::/0","via":"fe80::1","dev":"wan0","metric":10},{"destination":"0.0.0.0/0","dev":"wan0","metric":1}]}"#).unwrap();
        assert_eq!(desired(&Config::new(), &routes).unwrap(), routes);
        assert!(
            desired(&serde_json::from_str(r#"{"routes":[]}"#).unwrap(), &routes)
                .unwrap()
                .is_empty()
        );
        for invalid in ["10.0.0.1/24", "::/129", "0.0.0.0/33", "abc"] {
            assert!(
                parse(&format!(
                    r#"{{"routes":[{{"destination":"{invalid}","dev":"lo","metric":1}}]}}"#
                ))
                .is_err()
            )
        }
    }
}

pub mod linux;
/// 内核应答后保存的接口身份，防止同名接口重建后误删条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installed {
    pub route: Route,
    pub ifindex: u32,
    pub address: String,
    /// 可持久识别的硬件总线路径，虚拟接口可能没有该属性。
    pub device: Option<String>,
}

/// 读取内核快照并逐条修改；模拟测试与真实 iproute2 使用相同的恢复流程。
pub trait Backend {
    fn entries(&self, route: &Route) -> Result<Vec<serde_json::Value>>;
    fn identify(&self, route: &Route) -> Result<Installed>;
    fn change(&self, entry: &Installed, add: bool) -> Result<()>;
}
pub mod recovery;
