use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::io::{Error, Result};

// Preserve JSON values verbatim, including numbers beyond machine precision.
pub type Config = BTreeMap<String, Box<RawValue>>;

/// 一个可整体确认或回滚的配置版本；编号 0 表示初始空配置。
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub id: u64,
    pub config: Config,
}

/// 临时生效的版本及其原确认期限，重启时从快照恢复两者。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub version: Version,
    /// 确认窗口的右端点（Unix 毫秒），此刻起优先回滚。
    pub deadline_ms: u64,
}

/// 单目录内的事务快照，同时保留临时配置与回滚依据。
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// 缺失表示历史快照，旧配置内容永远不会自动产生路由管理权。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes: Option<crate::routes::recovery::Records>,
    pub confirmed: Version,
    /// 已分配的最大编号。回滚也保留它，避免迟到的确认请求命中新版本。
    pub last_id: u64,
    // 要求快照显式记录 pending，字段缺失可能表示数据损坏。
    #[serde(deserialize_with = "Option::deserialize")]
    pub pending: Option<Pending>,
}

impl State {
    /// 加载后核对版本关系，避免采用无法确定回滚目标的快照。
    pub fn validate(&self) -> Result<()> {
        if let Some(records) = &self.routes {
            if records.format != 1
                || records.context.netns.is_empty()
                || records.context.boot.is_empty()
            {
                return Err(Error::other("unsupported route snapshot"));
            }
            records.validate()?;
            if let Some(w) = &records.wan
                && w.pending.as_ref().map(|(v, _)| *v)
                    != self.pending.as_ref().map(|p| p.version.id)
            {
                return Err(Error::other("WAN journal differs from pending version"));
            }
            if let Some(b) = &records.bgp
                && b.pending.as_ref().map(|(v, _)| *v)
                    != self.pending.as_ref().map(|p| p.version.id)
            {
                return Err(Error::other("BGP journal differs from pending version"));
            }
            if let Some(p) = &records.ospf
                && p.journal.as_ref().map(|j| j.version)
                    != self.pending.as_ref().map(|p| p.version.id)
            {
                return Err(Error::other("OSPF journal differs from pending version"));
            }
            if let Some(a) = &records.addresses
                && a.journal.as_ref().map(|j| j.version)
                    != self.pending.as_ref().map(|p| p.version.id)
            {
                return Err(Error::other("address journal differs from pending version"));
            }
            if self.pending.is_some() != records.journal.is_some() {
                return Err(Error::other("missing route transaction state"));
            }
            if let Some(j) = &records.journal
                && (self.pending.as_ref().map(|p| p.version.id) != Some(j.version)
                    || j.changes
                        .iter()
                        .any(|c| c.before.is_none() && c.after.is_none()))
            {
                return Err(Error::other("inconsistent route journal"));
            }
        }
        if self.confirmed.id > self.last_id
            || (self.confirmed.id == 0 && !self.confirmed.config.is_empty())
            || self.pending.as_ref().is_some_and(|p| {
                p.version.id != self.last_id
                    || p.version.id <= self.confirmed.id
                    || p.deadline_ms == 0
            })
        {
            return Err(Error::other("inconsistent state snapshot"));
        }
        Ok(())
    }

    /// 返回当前生效配置；在确认窗口内为临时版本。
    pub fn active(&self) -> &Version {
        self.pending
            .as_ref()
            .map_or(&self.confirmed, |p| &p.version)
    }

    /// 在没有待确认变更时分配编号，按正整数秒计算确认窗口。
    pub fn commit(&mut self, config: Config, seconds: u64, now: u64) -> Result<()> {
        if self.pending.is_some() {
            return Err(Error::other("another change is pending"));
        }
        let deadline_ms = seconds
            .checked_mul(1000)
            .filter(|&ms| ms > 0)
            .and_then(|ms| now.checked_add(ms))
            .ok_or_else(|| Error::other("invalid confirmation window"))?;
        let id = self
            .last_id
            .checked_add(1)
            .ok_or_else(|| Error::other("version limit reached"))?;
        self.pending = Some(Pending {
            version: Version { id, config },
            deadline_ms,
        });
        self.last_id = id;
        Ok(())
    }

    /// 确认指定的待定版本；调用方须先检查是否已经到期。
    pub fn confirm(&mut self, id: u64) -> Result<()> {
        if self.pending.as_ref().map(|p| p.version.id) != Some(id) {
            return Err(Error::other("change is not pending"));
        }
        self.confirmed = self.pending.take().unwrap().version;
        Ok(())
    }

    /// 任一时钟到期即恢复已确认版本。返回 true 时调用方需要持久化。
    pub fn expire(&mut self, now: u64, monotonic_due: bool) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| now >= p.deadline_ms || monotonic_due)
        {
            self.pending = None;
            return true;
        }
        false
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config(n: u64) -> Config {
        serde_json::from_value(json!({"n":n})).unwrap()
    }

    #[test]
    fn commit_confirm_expire_and_keep_unique_ids() {
        let mut s = State::default();
        s.commit(config(1), 1, 1000).unwrap();
        assert_eq!(s.active().config["n"].get(), "1");
        assert!(!s.expire(1999, false));
        s.confirm(1).unwrap();
        s.commit(config(2), 1, 2000).unwrap();
        assert!(s.commit(config(3), 2, 2500).is_err());
        assert!(!s.expire(2999, false));
        assert!(s.expire(3000, false));
        assert_eq!(s.active().config["n"].get(), "1");
        assert!(s.confirm(2).is_err());
        s.commit(config(3), 1, 4000).unwrap();
        assert_eq!(s.active().id, 3);
        assert!(s.confirm(2).is_err());
        assert!(!s.expire(4000, false));
        assert!(s.expire(3500, true));
    }

    #[test]
    fn rejects_unrepresentable_or_zero_window() {
        let mut s = State::default();
        for (seconds, now) in [(0, 0), (u64::MAX, 0), (1, u64::MAX)] {
            assert!(s.commit(config(1), seconds, now).is_err());
        }
        s.last_id = u64::MAX;
        assert!(s.commit(config(1), 1, 0).is_err());
    }
}
