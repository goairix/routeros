//! 路由编辑协议。客户端可替换受管路由及显式编辑的地址集合，服务在原配置上合并，保留未知 JSON 字段及数值精度。
use crate::{
    ha::authority::Role,
    routes::{Route, normalize_routes},
    transaction::Config,
};
use serde::{Deserialize, Serialize};
use std::io::{Error, Result};

/// 草稿打开时的已确认版本；双机部署还绑定当时的集群、主机与任期。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditBase {
    pub version: u64,
    pub role: Option<Role>,
}

impl EditBase {
    pub(crate) fn check(&self, version: u64, role: Option<&Role>) -> Result<()> {
        if self.version != version || self.role.as_ref() != role {
            return Err(Error::other(
                "stale edit baseline; discard and review the current configuration",
            ));
        }
        Ok(())
    }
}

/// 编辑快照及条件提交负载共用同一种表示。routes 只来自已经核实的逻辑受管集合。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteDraft {
    pub base: EditBase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wan: Option<serde_json::Value>,
    pub routes: Vec<Route>,
    /// 只有本次编辑的协议实例进入提交。旧编辑客户端继续使用原响应形状。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<serde_json::Value>,
    /// 缺省时不解释历史配置中的同名字段，旧客户端也可继续只编辑路由。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addresses: Option<crate::interfaces::address::Intent>,
}
impl RouteDraft {
    pub(crate) fn merge(
        mut self,
        mut config: Config,
        baseline: &[Route],
    ) -> Result<(Config, Vec<Route>)> {
        normalize_routes(&mut self.routes)?;
        if (self.addresses.is_none() && self.protocols.is_none())
            || self.routes.len() != baseline.len()
            || self.routes.iter().any(|r| !baseline.contains(r))
        {
            config.insert(
                "routes".into(),
                serde_json::value::to_raw_value(&self.routes)?,
            );
        }
        if let Some(w) = self.wan {
            config.insert("wan".into(), serde_json::value::to_raw_value(&w)?);
        }
        if let Some(p) = self.protocols {
            config.insert("protocols".into(), serde_json::value::to_raw_value(&p)?);
        }
        if let Some(a) = self.addresses {
            config.insert(
                crate::interfaces::address::KEY.into(),
                serde_json::value::to_raw_value(&a)?,
            );
        }
        if serde_json::to_vec(&config)?.len() > super::FRAME_LIMIT {
            return Err(Error::other("edited config exceeds 1 MiB"));
        }
        Ok((config, self.routes))
    }
}
