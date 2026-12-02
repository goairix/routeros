//! 绝对期限和包含休眠的开机计时共同限制确认窗口。
use super::Ticket;
use serde::{Deserialize, Serialize};
use std::io::{Error, Result};

/// 由可信恢复流程独立核实的跨启动时间对应关系。单独一次 NTP 对时不足以建立它。
#[derive(Clone, Debug)]
pub struct BootContinuity {
    pub previous_boot_id: String,
    /// 将新样本映射到旧开机时间轴的毫秒数，包含停机期间的消耗。
    pub previous_boot_ms: u64,
}

/// 仲裁循环在开始处理命令时本地采样；不得接受请求方传入的时钟。
#[derive(Clone, Debug)]
pub struct ClockSample {
    pub wall_ms: u64,
    pub boot_ms: u64,
    pub boot_id: String,
    pub continuity: Option<BootContinuity>,
}
#[cfg(target_os = "linux")]
impl ClockSample {
    /// CLOCK_BOOTTIME 跨同次开机的进程重启且计入休眠。boot_id 改变后需要独立时间证据。
    pub fn linux() -> Result<Self> {
        use std::time::{SystemTime, UNIX_EPOCH};
        fn boot_ms() -> Result<u64> {
            let mut ts = std::mem::MaybeUninit::uninit();
            // clock_gettime 成功时初始化 timespec，之后才可读。
            if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, ts.as_mut_ptr()) } != 0 {
                return Err(Error::last_os_error());
            }
            let ts = unsafe { ts.assume_init() };
            let ms = i128::from(ts.tv_sec) * 1000 + i128::from(ts.tv_nsec) / 1_000_000;
            ms.try_into().map_err(Error::other)
        }
        let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let boot_id = id.trim().to_owned();
        if boot_id.is_empty() {
            return Err(Error::other("missing boot ID"));
        }
        // 被调度暂停时丢弃跨毫秒的样本对，避免拼接很久以前的单调时间和新的墙钟。
        for _ in 0..8 {
            let start = boot_ms()?;
            let wall_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(Error::other)?
                .as_millis()
                .try_into()
                .map_err(Error::other)?;
            if start == boot_ms()? {
                return Ok(Self {
                    wall_ms,
                    boot_ms: start,
                    boot_id,
                    continuity: None,
                });
            }
        }
        Err(Error::other("could not pair UTC and boot clock samples"))
    }
}

/// 单调上限在原启动周期内只会收紧。墙钟前跳观察到的较短预算也必须经得起重开。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Window {
    boot_id: String,
    anchor_ms: u64,
    end_ms: u64,
}

impl Window {
    pub(super) fn valid(&self, t: &Ticket) -> bool {
        !self.boot_id.is_empty()
            && self
                .end_ms
                .checked_sub(self.anchor_ms)
                .is_some_and(|d| d > 0 && d <= t.seconds.saturating_mul(1000))
    }
    pub(super) fn start(now: &ClockSample, ms: u64) -> Result<(u64, Self)> {
        if now.boot_id.is_empty() {
            return Err(Error::other("missing boot ID"));
        }
        let deadline = now
            .wall_ms
            .checked_add(ms)
            .ok_or_else(|| Error::other("UTC deadline overflow"))?;
        let end_ms = now
            .boot_ms
            .checked_add(ms)
            .ok_or_else(|| Error::other("boot deadline overflow"))?;
        Ok((
            deadline,
            Self {
                boot_id: now.boot_id.clone(),
                anchor_ms: now.boot_ms,
                end_ms,
            },
        ))
    }
    /// 期限处取零；只有能跨开机证明已耗时间时才换算到新的单调时间轴。
    pub(super) fn sample(&self, deadline: u64, now: &ClockSample) -> Result<(Self, u64)> {
        let same_boot = now.boot_id == self.boot_id;
        let comparable = if same_boot {
            now.boot_ms
        } else {
            now.continuity
                .as_ref()
                .filter(|c| c.previous_boot_id == self.boot_id && !now.boot_id.is_empty())
                .ok_or_else(|| Error::other("boot changed without verified elapsed time"))?
                .previous_boot_ms
        };
        if comparable < self.anchor_ms {
            return Err(Error::other("boot clock predates persisted sample"));
        }
        let left = self
            .end_ms
            .saturating_sub(comparable)
            .min(deadline.saturating_sub(now.wall_ms));
        let end_ms = now
            .boot_ms
            .checked_add(left)
            .ok_or_else(|| Error::other("boot deadline overflow"))?;
        if same_boot && end_ms == self.end_ms {
            return Ok((self.clone(), left));
        }
        Ok((
            Self {
                boot_id: now.boot_id.clone(),
                anchor_ms: now.boot_ms,
                end_ms,
            },
            left,
        ))
    }
}
