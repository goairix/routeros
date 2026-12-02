//! 一个节点的临时探测状态。协调器定时驱动，不持久化健康计数，也不跨节点复制。
use super::{
    Mode, Node, WanConfig,
    health::{Health, Monitor},
    linux::Plane,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Error, Result},
    time::Instant,
};

#[derive(Serialize)]
struct Observation {
    monitor: Monitor,
    usable: bool,
    error: Option<String>,
    changed_ms: u128,
    #[cfg(target_os = "linux")]
    #[serde(skip)]
    probe: Option<super::probe::Round>,
}

/// 对企业侧新流按地址族选择出口。首选无可用路径时双故障降级也不能选择它。
fn select(mode: Mode, preferred: usize, health: [Health; 2], available: [bool; 2]) -> [bool; 2] {
    let healthy = std::array::from_fn(|i| available[i] && health[i] == Health::Healthy);
    if healthy == [false, false] {
        return std::array::from_fn(|i| i == preferred && available[i]);
    }
    if mode == Mode::Balance {
        return healthy;
    }
    let choice = if healthy[preferred] {
        preferred
    } else {
        1 - preferred
    };
    std::array::from_fn(|i| i == choice)
}

#[derive(Default)]
pub struct Runtime {
    node: Option<Node>,
    generation: u64,
    round: u64,
    next: Option<Instant>,
    samples: BTreeMap<String, Observation>,
    down: [bool; 2],
    view: Value,
}
impl Runtime {
    pub fn view(&self) -> Value {
        if self.node.is_none() {
            json!({"enabled":false})
        } else {
            self.view.clone()
        }
    }

    /// 每代首次装载或探测目标改变时重新判定。单纯切换模式沿用已有观测。
    pub fn desired(
        &mut self,
        policy: Option<&WanConfig>,
        member: &str,
        installed: &Plane,
    ) -> Result<Plane> {
        let Some(cfg) = policy else {
            *self = Self::default();
            let mut retiring = installed.clone();
            retiring.draining = retiring.node.is_some();
            retiring.exits = [[false; 2]; 2];
            return Ok(retiring);
        };
        let mut n = cfg
            .nodes
            .iter()
            .find(|n| n.name == member)
            .ok_or_else(|| Error::other("WAN node is absent"))?
            .clone();
        n.lines.sort_by(|a, b| a.name.cmp(&b.name));
        if self.node.as_ref() != Some(&n) {
            self.node = Some(n.clone());
            self.samples.clear();
            self.next = None;
            self.round = 0;
            self.generation = self
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::other("WAN generation overflow"))?;
        }
        let now = Instant::now();
        let due = self.next.is_none_or(|t| now >= t);
        if due {
            let skipped = self
                .next
                .map_or(0, |t| now.saturating_duration_since(t).as_secs());
            self.round = self.round.saturating_add(1 + skipped);
            self.next = Some(now + std::time::Duration::from_secs(1));
        }
        let paths = if due && installed.node.as_ref() == Some(&n) {
            Some(super::linux::available_paths(installed)?)
        } else {
            None
        };
        let mut exits = [[false; 2]; 2];
        let mut families = Vec::new();
        for (f, selected) in exits.iter_mut().enumerate() {
            let mut health = [Health::Unknown; 2];
            let mut available = [false; 2];
            let mut lines = Vec::new();
            for (i, line) in n.lines.iter().enumerate() {
                let Some(path) = (if f == 0 { &line.ipv4 } else { &line.ipv6 }) else {
                    continue;
                };
                let key = format!("{}/{}", line.name, if f == 0 { "ipv4" } else { "ipv6" });
                let sample = self.samples.entry(key).or_insert_with(|| Observation {
                    monitor: Monitor::new(self.generation),
                    usable: false,
                    error: None,
                    changed_ms: 0,
                    #[cfg(target_os = "linux")]
                    probe: None,
                });
                #[cfg(target_os = "linux")]
                {
                    if let Some(probe) = &mut sample.probe {
                        match probe.poll(now) {
                            Ok(Some(replies)) => {
                                let before = sample.monitor.health;
                                sample
                                    .monitor
                                    .finish(self.generation, probe.number, replies);
                                if before != sample.monitor.health {
                                    sample.changed_ms = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_millis()
                                }
                                sample.probe = None;
                            }
                            Err(e) => {
                                sample.error = Some(e.to_string());
                                sample.probe = None;
                                sample.usable = false;
                            }
                            Ok(None) => {}
                        }
                    }
                    if due {
                        match super::probe::Round::start(path, i, self.generation, self.round, now)
                        {
                            Ok(r) => {
                                sample.probe = Some(r);
                                sample.usable = paths.as_ref().is_none_or(|up| up[f][i]);
                                sample.error = None;
                            }
                            Err(e) => {
                                sample.probe = None;
                                sample.usable = false;
                                sample.error = Some(e.to_string());
                            }
                        }
                    }
                }
                health[i] = sample.monitor.health;
                available[i] = sample.usable;
                lines.push(json!({"name":line.name,"targets":path.targets,"observation":sample}));
            }
            *selected = select(
                cfg.mode,
                usize::from(n.lines[1].name == cfg.preferred),
                health,
                available,
            );
            let down = health == [Health::Down; 2];
            if down != self.down[f] {
                eprintln!(
                    "WAN IPv{} all probes down: {down}",
                    if f == 0 { 4 } else { 6 }
                );
                self.down[f] = down
            }
            let reason = if !selected.contains(&true) {
                "no_usable_exit"
            } else if down {
                "all_down"
            } else if !health.contains(&Health::Healthy) {
                "unknown"
            } else {
                "healthy"
            };
            families.push(json!({"family":if f==0{"ipv4"}else{"ipv6"},"reason":reason,"lines":lines,
                "exits":n.lines.iter().zip(*selected).filter_map(|(l,yes)|yes.then_some(&l.name)).collect::<Vec<_>>() }));
        }
        self.view =
            json!({"enabled":true,"mode":cfg.mode,"preferred":cfg.preferred,"families":families});
        Plane::build(&n, exits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wan_health_all_down_uses_available_preferred() {
        assert_eq!(
            select(Mode::Balance, 1, [Health::Down; 2], [true; 2]),
            [false, true]
        );
        assert_eq!(
            select(Mode::Failover, 1, [Health::Down; 2], [true, false]),
            [false, false]
        );
        assert_eq!(
            select(
                Mode::Failover,
                0,
                [Health::Down, Health::Healthy],
                [true; 2]
            ),
            [false, true]
        );
    }
}
