//! 路由编辑协议。客户端只替换受管路由集合，服务在原配置上合并，保留未知 JSON 字段及数值精度。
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
    pub routes: Vec<Route>,
}
impl RouteDraft {
    pub(crate) fn merge(mut self, mut config: Config) -> Result<Config> {
        normalize_routes(&mut self.routes)?;
        config.insert(
            "routes".into(),
            serde_json::value::to_raw_value(&self.routes)?,
        );
        if serde_json::to_vec(&config)?.len() > super::FRAME_LIMIT {
            return Err(Error::other("edited config exceeds 1 MiB"));
        }
        Ok(config)
    }
}
