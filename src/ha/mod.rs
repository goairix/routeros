//! 管理双机路由器的配置复制，记录哪一版配置已获准生效，以及何时必须确认。
//!
//! [`bootstrap::init`] 从已确认的单机配置建立双端基线，集群初始为无主状态。
//! [`wire`] 通过本机私有 Unix 套接字传输基线和候选正文。备机由 [`replica::Replica::stage`]
//! 核验并持久保存正文后返回回执。主机申请让候选生效时，[`authority`] 核对任期和回执，
//! 并持久记录决定。[`node`] 串行协调配置提交、限时确认和到期恢复。换任后，节点重新采样并沿用原截止时间。
//!
//! [`ConfigImage`] 包含配置和已核实的受管路由集合，两端对传输的原始字节计算 [`digest`]。
//! 地址意图分别列出普通节点地址和共享 VIP；ifindex、MAC 及写入回执只保存在本节点。
//! 两端在各自命名空间预检双栈地址和静态路由。备机在关闭转发时追平已确认基线后才能出具回执。
//! 节点按本机接口身份和逐键日志写入、回读与恢复；仲裁确认同一候选时沿用已有内核条目。
//!
//! 在 Linux 隔离实验中，`gate` 通过内核限时集合控制节点双栈转发。仲裁器先关闭并回读
//! 旧主的业务端口对端，再持久记录新任期。新主的本地门禁保持关闭，直到节点核实应用结果。

pub mod authority;
pub mod bootstrap;
pub mod node;

use crate::{
    routes::{Route, normalize_routes},
    transaction::Config,
};
use serde::{Deserialize, Serialize};
use std::io::{Error, Result};

/// 复制双方对同一份原始字节计算摘要。config 中的 routes 字段本身不代表管理权。
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigImage {
    format: u32,
    pub config: Config,
    /// 经核实的受管集合，按规范前缀和 metric 排序。
    pub managed: Vec<Route>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addresses: Option<crate::interfaces::address::Intent>,
}

impl ConfigImage {
    /// 单次编码保留普通 JSON 的数值和数组顺序，只对受管集合规范化。
    pub fn encode(config: &Config, managed: &[Route]) -> Result<Vec<u8>> {
        Self::encode_with_addresses(config, managed, None)
    }
    /// 地址能力单独标记。旧正文保留原字节和摘要，任意 config 字段都不能产生所有权。
    pub fn encode_with_addresses(
        config: &Config,
        managed: &[Route],
        mut addresses: Option<crate::interfaces::address::Intent>,
    ) -> Result<Vec<u8>> {
        if let Some(a) = &mut addresses {
            a.canonicalize();
        }
        let mut managed = managed.to_vec();
        normalize_routes(&mut managed)?;
        managed.sort_by(|a, b| a.key().cmp(&b.key()));
        Ok(serde_json::to_vec(&Self {
            format: if addresses.is_some() { 2 } else { 1 },
            addresses,
            config: config.clone(),
            managed,
        })?)
    }

    /// 当前节点只应用自己的普通地址，持有业务任期时再加入共享地址。
    pub(super) fn local_addresses(
        &self,
        node: &str,
        active: bool,
    ) -> Vec<crate::interfaces::address::Address> {
        self.addresses
            .iter()
            .flat_map(|a| {
                a.node_addresses(node)
                    .iter()
                    .chain(a.vip.iter().filter(|_| active))
            })
            .cloned()
            .collect()
    }
    /// 接收端在校验原始字节摘要后解析，拒绝未知格式及非规范受管集合。
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let image: Self = serde_json::from_slice(bytes)?;
        if image.format != if image.addresses.is_some() { 2 } else { 1 } {
            return Err(Error::other("unsupported config image format"));
        }
        let mut normalized = image.managed.clone();
        normalize_routes(&mut normalized)?;
        if normalized != image.managed || !normalized.is_sorted_by(|a, b| a.key() < b.key()) {
            return Err(Error::other("non-canonical managed routes"));
        }
        Ok(image)
    }
}

/// 按磁盘或线路上的原始正文计算 SHA-256，两端无需重新编码。
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 is 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        routes::Installed,
        store::{HaSnapshot, SaveError, Store},
    };
    use std::{fs, io::ErrorKind};

    #[test]
    fn image_identity() {
        let config: Config = serde_json::from_str(
            r#"{
            "routes":[{"destination":"::/0","metric":1024,"dev":"wan"}],
            "other":[7, {"exact":18446744073709551617891}, 1],
            "text":"line1\nline2"
        }"#,
        )
        .unwrap();
        let route = crate::routes::desired(&config, &[]).unwrap().remove(0);
        let a = Installed {
            route,
            ifindex: 3,
            address: "00:00:00:00:00:01".into(),
            device: None,
        };
        let mut b = a.clone();
        b.ifindex = 17;
        let encode = |installed: &Installed| {
            ConfigImage::encode(&config, std::slice::from_ref(&installed.route)).unwrap()
        };
        let legacy = ConfigImage::encode(&config, &[]).unwrap();
        let managed = encode(&a);
        assert_ne!(digest(&legacy), digest(&managed));
        assert_eq!(managed, encode(&b));
        let decoded = ConfigImage::decode(&legacy).unwrap();
        assert!(ConfigImage::decode(br#"{"format":2,"config":{},"managed":[]}"#).is_err());
        assert!(decoded.managed.is_empty());
        assert_eq!(
            decoded.config["other"].get(),
            r#"[7, {"exact":18446744073709551617891}, 1]"#
        );
        assert_eq!(decoded.config["text"].get(), r#""line1\nline2""#);
        assert_eq!(decoded.format, 1);
        let mut ipv6 = a.route.clone();
        ipv6.destination = "0:0:0:0:0:0:0:0/0".into();
        ipv6.metric = 0;
        let ipv4 = Route {
            destination: "10.0.0.0/8".into(),
            ..a.route.clone()
        };
        assert_eq!(
            ConfigImage::encode(&config, &[ipv4.clone(), ipv6.clone()]).unwrap(),
            ConfigImage::encode(&config, &[a.route.clone(), ipv4]).unwrap()
        );
        assert!(ConfigImage::encode(&config, &[ipv6, a.route]).is_err());
        // SHA-256 of the empty message, independent of image encoding.
        assert_eq!(
            digest(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55
            ]
        );
    }

    #[test]
    fn strict_reopen() {
        let dir = std::env::temp_dir().join(format!("routeros-strict-{}", std::process::id()));
        assert!(Store::open_existing(&dir).is_err());
        assert!(!dir.exists());
        let mut store = Store::open(&dir).unwrap();
        assert!(Store::open_existing(&dir).is_err());
        let kind = HaSnapshot::Authority;
        assert_eq!(
            store.read_ha::<u64>(kind).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        assert!(matches!(store.save_ha(kind, &1), Err(SaveError::Before(_))));
        store.create_ha(kind, &41).unwrap();
        assert!(matches!(
            store.create_ha(kind, &0),
            Err(SaveError::Before(_))
        ));
        assert_eq!(store.read_ha::<u64>(kind).unwrap(), 41);
        store.fail_directory_sync = true;
        assert!(matches!(store.save_ha(kind, &42), Err(SaveError::After(_))));
        drop(store);
        let mut store = Store::open_existing(&dir).unwrap();
        assert_eq!(store.read_ha::<u64>(kind).unwrap(), 42);
        let authority = dir.join("ha-authority.json");
        fs::copy(&authority, dir.join("ha-replica.json")).unwrap();
        assert!(store.read_ha::<u64>(HaSnapshot::Replica).is_err());
        fs::write(&authority, b"broken").unwrap();
        assert!(store.read_ha::<u64>(kind).is_err());
        assert!(store.create_ha(kind, &0).is_err());
        assert_eq!(fs::read(authority).unwrap(), b"broken");
        assert!(!dir.join("state.json").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}

pub mod replica;
pub mod wire;

#[cfg(target_os = "linux")]
pub mod gate;
