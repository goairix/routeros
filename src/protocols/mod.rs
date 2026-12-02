//! 动态路由配置入口。协议意图可跨节点复制，配置回执和运行状态由对应节点持有。
pub mod bgp;
pub mod frr;
pub mod ospf;

use crate::transaction::Config;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::{Error, Result},
};

/// 两种协议共享文件信封；先分派协议名，再交给各自的强类型模型检查实例。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Patch {
    format: u8,
    nodes: BTreeMap<String, BTreeMap<String, Value>>,
}
impl Patch {
    pub(crate) fn parse(raw: &serde_json::value::RawValue) -> Result<Self> {
        let patch: Self = serde_json::from_str(raw.get())?;
        if patch.format != 1
            || patch
                .nodes
                .values()
                .flat_map(|p| p.keys())
                .any(|k| !matches!(k.as_str(), "ospf" | "ospfv3" | "bgp"))
        {
            return Err(Error::other("unsupported routing protocol or format"));
        }
        Ok(patch)
    }

    pub(crate) fn has_bgp(&self) -> bool {
        self.nodes.values().any(|p| p.contains_key("bgp"))
    }
}

/// 执行器未接通的入口必须在版本分配之前拒绝显式协议提交。
pub(crate) fn guard_bgp(config: &Config) -> Result<()> {
    if let Some(raw) = config.get("protocols")
        && Patch::parse(raw)?.has_bgp()
    {
        return Err(Error::other("eBGP backend not enabled"));
    }
    Ok(())
}
