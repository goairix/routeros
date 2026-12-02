//! 节点本地的 WAN 内核写入回执。写前保存完整前后态，写后回读，重启时据此补偿。
use super::{
    WanConfig,
    linux::{self, Plane},
    runtime::Runtime,
};
use serde::{Deserialize, Serialize};
use std::io::{Error, Result};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Records {
    pub confirmed: Option<WanConfig>,
    /// 候选即使显式撤销策略，也必须关联同一配置版本和原确认期限。
    pub pending: Option<(u64, Option<WanConfig>)>,
    pub installed: Plane,
    /// 非空表示现场可能是一次尚未收到完整回执的内核批次。
    pub writing: Option<Plane>,
    #[serde(default)]
    restoring: bool,
}
impl Records {
    pub fn target(&self) -> Option<&WanConfig> {
        self.pending
            .as_ref()
            .map_or(self.confirmed.as_ref(), |(_, p)| p.as_ref())
    }
    pub fn verify(&self) -> Result<()> {
        if self.writing.is_some() {
            return Err(Error::other("WAN write not acknowledged"));
        }
        linux::verify(&self.installed)
    }
    /// 写入前固化意图，允许协调器在存储结果不确定时停止后续变更。
    pub fn apply(
        &mut self,
        policy: Option<&WanConfig>,
        node: &str,
        rt: &mut Runtime,
        rollback: bool,
        mut save: impl FnMut(&Self) -> Result<()>,
    ) -> Result<()> {
        if let Some(next) = &self.writing {
            if self.restoring {
                linux::restore(&self.installed, next)?;
                self.installed = next.clone();
            } else {
                linux::restore(next, &self.installed)?;
            }
            self.restoring = false;
            self.writing = None;
            save(self)?;
        }
        let mut next = rt.desired(policy, node, &self.installed)?;
        if next.draining && !(0..2).any(|i| linux::slot_in_use(i).unwrap_or(true)) {
            next = Plane::default();
        }
        if next == self.installed {
            if rollback {
                self.verify()?;
            }
            return Ok(());
        }
        if let (Some(old), Some(new)) = (&self.installed.node, &next.node) {
            for (i, (a, b)) in old.lines.iter().zip(&new.lines).enumerate() {
                let binding = |l: &super::Line| {
                    [l.ipv4.as_ref(), l.ipv6.as_ref()]
                        .map(|p| p.map(|p| (p.dev.clone(), p.gateway)))
                };
                if (a.name != b.name || binding(a) != binding(b)) && linux::slot_in_use(i)? {
                    return Err(Error::other(
                        "WAN line label still reserved by existing connections",
                    ));
                }
            }
        }
        let selection = self.installed.node.is_some()
            && self.installed.node == next.node
            && self.installed.draining == next.draining;
        if !rollback && selection {
            linux::update_selection(&self.installed, &next, false)?;
        } else if !rollback {
            linux::verify(&self.installed)?;
        }
        self.restoring = rollback;
        self.writing = Some(next.clone());
        save(self)?;
        if rollback {
            linux::restore(&self.installed, &next)?;
        } else if selection {
            linux::update_selection(&self.installed, &next, true)?;
        } else {
            linux::transition(&self.installed, &next, false)?;
        }
        self.restoring = false;
        self.installed = next;
        self.writing = None;
        save(self)
    }
}
