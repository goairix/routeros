//! 每个线路和地址族各自持有一个状态机。只有当前配置的完整探测轮次可推进状态。
use serde::Serialize;

/// 探测和已撤销策略的连接排空检查间隔。
pub const INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    /// 本代次的观测尚未达到判定门限。
    Unknown,
    Healthy,
    Down,
}

/// 保留最近一轮三个目标的结果；重复响应由探测器按目标槽去重。
#[derive(Clone, Debug, Serialize)]
pub struct Monitor {
    generation: u64,
    round: u64,
    pub health: Health,
    pub failures: u8,
    pub recoveries: u8,
    pub replies: Option<[bool; 3]>,
    pub changed_round: u64,
}

impl Monitor {
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            round: 0,
            health: Health::Unknown,
            failures: 0,
            recoveries: 0,
            replies: None,
            changed_round: 0,
        }
    }
    /// 跳过轮次会打断连续性，延迟和重复提交不影响计数。
    pub fn finish(&mut self, generation: u64, round: u64, replies: [bool; 3]) -> bool {
        if generation != self.generation || round <= self.round {
            return false;
        }
        if round - self.round > 1 {
            self.failures = 0;
            self.recoveries = 0
        }
        self.round = round;
        self.replies = Some(replies);
        let count = replies.into_iter().filter(|r| *r).count();
        self.failures = if count == 0 {
            (self.failures + 1).min(3)
        } else {
            0
        };
        self.recoveries = if count >= 2 {
            (self.recoveries + 1).min(2)
        } else {
            0
        };
        let next = if self.failures == 3 {
            Health::Down
        } else if self.recoveries == 2 {
            Health::Healthy
        } else {
            self.health
        };
        if next != self.health {
            self.changed_round = round;
            self.health = next
        }
        true
    }
}
