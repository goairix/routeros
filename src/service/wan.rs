//! 在现有配置版本与命名空间写锁内驱动 WAN 探测、提交和回滚。
use super::*;
use crate::wan::{Edit, recovery::Records as WanRecords};

pub(super) fn prepare(
    records: &mut Records,
    config: &Config,
    version: u64,
    explicit: bool,
    addresses: &[crate::interfaces::address::Address],
) -> Result<()> {
    let edit = if explicit {
        crate::wan::edit(config, &["local"])?
    } else {
        Edit::Inherit
    };
    if !matches!(edit, Edit::Replace(_)) && records.wan.is_none() {
        return Ok(());
    }
    let w = records.wan.get_or_insert_with(WanRecords::default);
    w.verify()?;
    let policy = match edit {
        Edit::Clear => None,
        Edit::Replace(p) => Some(p),
        Edit::Inherit => w.confirmed.clone(),
    };
    if let Some(p) = &policy {
        p.check_bindings("local", addresses, records.addresses.as_ref())?;
    }
    w.pending = Some((version, policy));
    Ok(())
}
impl Manager {
    pub(super) fn wan_stage(&mut self, rollback: bool) -> Result<()> {
        let Some(mut w) = self.state.routes.as_ref().and_then(|r| r.wan.clone()) else {
            return Ok(());
        };
        let policy = if rollback {
            w.confirmed.as_ref()
        } else {
            w.target()
        }
        .cloned();
        w.apply(
            policy.as_ref(),
            "local",
            &mut self.wan_runtime,
            rollback,
            |next| {
                self.state.routes.as_mut().unwrap().wan = (!next.released()).then(|| next.clone());
                self.store.save(&self.state).map_err(|e| {
                    self.storage_uncertain = true;
                    e.into_io()
                })
            },
        )
    }
}
