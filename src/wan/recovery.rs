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
    /// 磁盘回执是恢复写内核的依据，读取后先核对策略、路径及写入方向。
    pub(crate) fn validate(&self) -> Result<()> {
        for p in self
            .confirmed
            .iter()
            .chain(self.pending.iter().filter_map(|(_, p)| p.as_ref()))
        {
            let members: Vec<_> = p.nodes.iter().map(|n| n.name.as_str()).collect();
            p.validate(&members)?;
        }
        self.installed.validate()?;
        if let Some(next) = &self.writing {
            next.validate()?;
        } else if self.restoring {
            return Err(Error::other("WAN restore missing write intent"));
        }
        Ok(())
    }

    /// 策略、待确认意图和最后一条依赖路径均已释放后，可丢弃本地所有权回执。
    pub(crate) fn released(&self) -> bool {
        self.confirmed.is_none()
            && self.pending.is_none()
            && self.writing.is_none()
            && self.installed.node.is_none()
    }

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
        let next = rt.desired(policy, node, &self.installed)?;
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
                if (old.ingress != new.ingress || a.name != b.name || binding(a) != binding(b))
                    && linux::slot_in_use(i)?
                {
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
            linux::transition(&self.installed, &next)?;
        }
        self.restoring = false;
        self.installed = next;
        self.writing = None;
        save(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wan_recovery_checks_both_sides_of_write_receipt() {
        let mut records = Records::default();
        assert!(records.validate().is_ok());
        let invalid = Plane {
            exits: [[true; 2]; 2],
            ..Plane::default()
        };
        records.writing = Some(invalid.clone());
        assert!(records.validate().is_err());
        records.writing = None;
        records.installed = invalid;
        assert!(records.validate().is_err());
        records.installed = Plane::default();
        records.restoring = true;
        assert!(records.validate().is_err());
    }
}
