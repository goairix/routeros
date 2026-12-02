//! FRR 本机管理套接字与默认实例的受管配置投影。
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ospf_frr_real_running_and_external_config() {
        let raw = "frr version 8.4.4\nfrr defaults traditional\n!\ninterface transit0\n ipv6 ospf6 area 0.0.0.0\n ipv6 ospf6 passive\nexit\n!\nrouter ospf6\n ospf6 router-id 192.0.2.1\nexit\n!\n";
        let parsed = Running::parse(Family::V3, raw).unwrap();
        assert_eq!(parsed.facts.len(), 4);
        assert!(
            Running::parse(
                Family::V3,
                &raw.replace(" ospf6 router-id", " redistribute static\n ospf6 router-id")
            )
            .is_err()
        );
        assert!(Running::parse(Family::V3, "").is_err());
    }
}
use super::{Family, Instance};
use crate::interfaces::address::validate_device;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io::{Error, Result},
    net::Ipv4Addr,
};

impl Family {
    pub fn daemon(self) -> &'static str {
        match self {
            Self::V2 => "ospfd",
            Self::V3 => "ospf6d",
        }
    }
    fn router(self) -> &'static str {
        match self {
            Self::V2 => "ospf",
            Self::V3 => "ospf6",
        }
    }
    fn interface(self) -> &'static str {
        match self {
            Self::V2 => "ip ospf",
            Self::V3 => "ipv6 ospf6",
        }
    }
    fn show(self) -> &'static str {
        match self {
            Self::V2 => "ip ospf",
            Self::V3 => "ipv6 ospf6",
        }
    }
}

/// 默认实例中独立回读的配置事实；排序保证先建实例后启接口，撤销时反序。
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Fact {
    Router,
    Id(Ipv4Addr),
    Area(String),
    Passive(String),
}

/// 完整默认实例快照。未知协议命令会使读取报错，保护无法重建的外部配置。
#[derive(Clone, Default, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Running {
    pub facts: BTreeSet<Fact>,
}
impl Running {
    pub fn target(instance: Option<&Instance>) -> Self {
        let mut s = Self::default();
        if let Some(i) = instance {
            s.facts.extend([Fact::Router, Fact::Id(i.router_id)]);
            for a in &i.interfaces {
                s.facts.insert(Fact::Area(a.dev.clone()));
                if a.passive {
                    s.facts.insert(Fact::Passive(a.dev.clone()));
                }
            }
        }
        s
    }
    fn parse(f: Family, text: &str) -> Result<Self> {
        if !text.starts_with("frr version ") || !text.ends_with('\n') {
            return Err(Error::other("incomplete FRR running configuration"));
        }
        let router = format!("router {}", f.router());
        let id = format!("{} router-id ", f.router());
        let mut section = "";
        let mut facts = BTreeSet::new();
        for line in text.lines() {
            if line.trim().is_empty() || line == "!" {
                continue;
            }
            if !line.starts_with(' ') {
                section = line;
                if section == router {
                    facts.insert(Fact::Router);
                }
                continue;
            }
            let cmd = line.trim();
            let fact = if section == router {
                let address = cmd
                    .strip_prefix(&id)
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| Error::other(format!("unmanaged FRR {section}: {cmd}")))?;
                Fact::Id(address)
            } else if let Some(dev) = section.strip_prefix("interface ") {
                let Some(rest) = cmd
                    .strip_prefix(f.interface())
                    .and_then(|s| s.strip_prefix(' '))
                else {
                    continue;
                };
                validate_device(dev)?;
                match rest {
                    "area 0" | "area 0.0.0.0" => Fact::Area(dev.into()),
                    "passive" => Fact::Passive(dev.into()),
                    _ => return Err(Error::other(format!("unmanaged FRR {section}: {cmd}"))),
                }
            } else {
                continue;
            };
            if !facts.insert(fact) {
                return Err(Error::other("duplicate FRR configuration entry"));
            }
        }
        Ok(Self { facts })
    }
    /// 逐项生成变更。旧 ID 先撤下，未知协议配置已在读回时被拒绝。
    pub fn delta(&self, target: &Self) -> Vec<(Fact, bool)> {
        self.facts
            .iter()
            .rev()
            .filter(|x| !target.facts.contains(x))
            .cloned()
            .map(|x| (x, false))
            .chain(
                target
                    .facts
                    .difference(&self.facts)
                    .cloned()
                    .map(|x| (x, true)),
            )
            .collect()
    }
}

pub use crate::protocols::frr::Binding;

impl Binding {
    pub fn generation(&self, f: Family) -> Result<String> {
        self.daemon_generation(f.daemon())
    }
    pub fn read_running(&self, f: Family) -> Result<Running> {
        Running::parse(f, &self.session(f.daemon())?.cmd("write terminal")?)
    }
    pub fn operational(&self, f: Family, field: &str) -> Result<Value> {
        if !matches!(field, "neighbor" | "route" | "interface") {
            return Err(Error::other("unknown OSPF status query"));
        }
        let text = self
            .session(f.daemon())?
            .cmd(&format!("show {} {field} json", f.show()))?;
        serde_json::from_str(&text).map_err(Error::other)
    }
    /// 同一管理会话先进入配置模式并重新比较基线，只允许执行一项已校验的变更。
    pub fn change(&self, f: Family, before: &Running, fact: &Fact, add: bool) -> Result<()> {
        let mut s = self.session(f.daemon())?;
        s.cmd("configure terminal")?;
        let actual = Running::parse(f, &s.cmd("do write terminal")?)?;
        if actual != *before {
            return Err(Error::other(format!(
                "{} running configuration changed",
                f.daemon()
            )));
        }
        let no = if add { "" } else { "no " };
        let router = format!("router {}", f.router());
        match fact {
            Fact::Router => {
                s.cmd(&format!("{no}{router}"))?;
            }
            Fact::Id(id) => {
                s.cmd(&router)?;
                s.cmd(&format!("{no}{} router-id {id}", f.router()))?;
            }
            Fact::Area(dev) | Fact::Passive(dev) => {
                validate_device(dev)?;
                s.cmd(&format!("interface {dev}"))?;
                let suffix = if matches!(fact, Fact::Area(_)) {
                    "area 0.0.0.0"
                } else {
                    "passive"
                };
                s.cmd(&format!("{no}{} {suffix}", f.interface()))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    use std::path::Path;
    #[test]
    fn ospf_frr_does_not_fall_back_or_merge_foreign_instances() {
        assert!(Binding::open(Path::new(".")).is_err());
        let a = Binding::open(&std::env::temp_dir()).unwrap();
        assert!(a.read_running(Family::V2).is_err());
        let raw = "frr version 8.4.4\nfrr defaults traditional\nrouter ospf vrf blue\n redistribute static\nexit\nrouter ospf\n ospf router-id 192.0.2.1\nexit\n!\n";
        assert_eq!(Running::parse(Family::V2, raw).unwrap().facts.len(), 2);
    }
}
