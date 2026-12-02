//! 查询服务节点所在网络命名空间的接口和 IPv4/IPv6 地址。单机、主机和备机均从本机读取。
//! 结果采用 iproute2 的 JSON 行格式，保留无地址接口、运行状态、链路标志及每个地址的前缀长度。
//! 只读查询无需所有权。address 校验配置意图，recovery 由持有命名空间写锁的协调器调用，保存并核对每次写入回执。

pub mod address;

use crate::iproute2;
use serde_json::Value;
use std::io::Result;

/// name 缺省时返回全部接口。指定时只查询该设备，设备不存在时传回 iproute2 错误。
pub(crate) fn show(name: Option<&str>) -> Result<Vec<Value>> {
    match name {
        Some(name) => iproute2::rows(&["-j", "address", "show", "dev", name]),
        None => iproute2::rows(&["-j", "address", "show"]),
    }
}

pub mod recovery;
