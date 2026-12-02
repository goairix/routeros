use super::*;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

/// 每个用例持有单独的私有目录，重开时仍使用同一份磁盘状态。
struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(std::env::temp_dir().join(format!(
            "routeros-authority-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }
    fn create(&self) -> Authority {
        let store = Store::open(&self.0).unwrap();
        let mut a = Authority::create(
            store,
            "lab".into(),
            ["A".into(), "B".into()],
            baseline(),
            47,
        )
        .unwrap();
        a.decide(promote(0, None, "A"), clock(0)).unwrap();
        a
    }
    fn open(&self, checkpoint: &Checkpoint) -> Result<Authority> {
        Authority::open(Store::open_existing(&self.0)?, checkpoint)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn baseline() -> ImageRef {
    ImageRef {
        version: 41,
        digest: [1; 32],
    }
}
fn clock(ms: u64) -> ClockSample {
    ClockSample {
        wall_ms: 100_000 + ms,
        boot_ms: 50_000 + ms,
        boot_id: "boot-1".into(),
        continuity: None,
    }
}
fn role(term: u64, owner: Option<&str>) -> Role {
    Role {
        cluster: "lab".into(),
        term,
        owner: owner.map(String::from),
    }
}
fn primary() -> Role {
    role(1, Some("A"))
}
fn promote(term: u64, owner: Option<&str>, next: &str) -> Command {
    Command::Handover {
        previous: role(term, owner),
        next: next.into(),
    }
}
fn register(id: &str) -> Command {
    Command::Register {
        caller: primary(),
        request: id.into(),
        base: baseline(),
        candidate: [2; 32],
        seconds: 10,
    }
}
fn start(a: &mut Authority) -> Ticket {
    a.decide(register("r"), clock(0))
        .unwrap()
        .record
        .unwrap()
        .ticket
}
fn activate(t: &Ticket) -> Command {
    Command::Activate {
        caller: primary(),
        receipt: Receipt {
            node: "B".into(),
            ticket: t.clone(),
        },
    }
}
fn confirm(t: &Ticket, caller: Role) -> Command {
    Command::Confirm {
        caller,
        request: t.request.clone(),
        version: t.candidate.version,
    }
}
fn cancel(t: &Ticket, expected: Phase) -> Command {
    Command::Cancel {
        caller: primary(),
        request: t.request.clone(),
        version: t.candidate.version,
        expected,
    }
}
fn lookup(a: &mut Authority, id: &str, now: ClockSample) -> Result<Decision> {
    a.decide(Command::Lookup { request: id.into() }, now)
}
fn phase(d: Decision) -> Phase {
    d.record.unwrap().phase
}

#[test]
fn registration_replay_and_competing_requests() {
    let lab = Lab::new();
    let mut a = lab.create();
    let t = start(&mut a);
    assert_eq!(t.candidate.version, 48);
    assert_eq!(t.deadline_ms, 110_000);
    assert_eq!(
        a.decide(register("r"), clock(1000))
            .unwrap()
            .record
            .unwrap()
            .ticket,
        t
    );
    let mut different = register("r");
    if let Command::Register { seconds, .. } = &mut different {
        *seconds = 11;
    }
    assert!(a.decide(different, clock(1000)).is_err());
    assert!(a.decide(register("another"), clock(1000)).is_err());
    let mut wrong = activate(&t);
    if let Command::Activate { receipt, .. } = &mut wrong {
        receipt.ticket.base.digest = [9; 32];
    }
    assert!(a.decide(wrong, clock(1000)).is_err());
    assert_eq!(
        phase(
            a.decide(cancel(&t, Phase::Registered), clock(1000))
                .unwrap()
        ),
        Phase::Cancelled
    );
    assert!(a.decide(activate(&t), clock(1000)).is_err());
    assert_eq!(
        a.decide(register("another"), clock(2000))
            .unwrap()
            .record
            .unwrap()
            .ticket
            .candidate
            .version,
        49
    );
    assert_eq!(
        phase(lookup(&mut a, "r", clock(2000)).unwrap()),
        Phase::Cancelled
    );
}
#[test]
fn competing_final_decisions() {
    for confirm_first in [true, false] {
        let lab = Lab::new();
        let mut a = lab.create();
        let t = start(&mut a);
        a.decide(activate(&t), clock(1)).unwrap();
        // 迟到的准备阶段撤销不能撤回已经激活的候选。
        assert!(a.decide(cancel(&t, Phase::Registered), clock(2)).is_err());
        let yes = confirm(&t, primary());
        let no = cancel(&t, Phase::Pending);
        let (first, late, expected) = if confirm_first {
            (yes, no, Phase::Confirmed)
        } else {
            (no, yes, Phase::Cancelled)
        };
        assert_eq!(phase(a.decide(first.clone(), clock(2)).unwrap()), expected);
        assert!(a.decide(late, clock(3)).is_err());
        assert_eq!(phase(a.decide(first, clock(11_000)).unwrap()), expected);
    }
}
#[test]
fn handover_orders_activation_and_keeps_original_deadline() {
    for activated in [true, false] {
        let lab = Lab::new();
        let mut a = lab.create();
        let t = start(&mut a);
        if activated {
            a.decide(activate(&t), clock(1)).unwrap();
        }
        let d = a.decide(promote(1, Some("A"), "B"), clock(3000)).unwrap();
        assert_eq!(d.role, role(2, Some("B")));
        assert!(a.decide(activate(&t), clock(3001)).is_err());
        assert!(a.decide(confirm(&t, primary()), clock(3001)).is_err());
        let observed = lookup(&mut a, "r", clock(4000)).unwrap();
        if activated {
            assert_eq!(observed.remaining_ms, Some(6000));
            assert_eq!(observed.record.unwrap().ticket, t);
            assert_eq!(
                phase(a.decide(confirm(&t, d.role), clock(9999)).unwrap()),
                Phase::Confirmed
            );
        } else {
            assert_eq!(phase(observed), Phase::Cancelled);
        }
    }
}

#[test]
fn original_window_survives_reopen_and_clock_steps() {
    for (sample, finish_ms) in [
        (clock(7000), 10_000),
        (
            ClockSample {
                wall_ms: 92_000,
                ..clock(7000)
            },
            12_000,
        ),
        (
            ClockSample {
                wall_ms: 109_000,
                ..clock(4000)
            },
            5_000,
        ),
    ] {
        let lab = Lab::new();
        let mut a = lab.create();
        let t = start(&mut a);
        a.decide(activate(&t), clock(1)).unwrap();
        let d = lookup(&mut a, "r", sample).unwrap();
        drop(a);
        let mut a = lab.open(&d.checkpoint).unwrap();
        let end = ClockSample {
            wall_ms: 93_000,
            ..clock(finish_ms)
        };
        assert!(a.decide(confirm(&t, primary()), end.clone()).is_err());
        assert_eq!(phase(lookup(&mut a, "r", end).unwrap()), Phase::Expired);
    }
}
#[test]
fn boot_change_needs_evidence_but_terminal_history_remains_available() {
    let lab = Lab::new();
    let mut a = lab.create();
    let t = start(&mut a);
    a.decide(cancel(&t, Phase::Registered), clock(1000))
        .unwrap();
    a.decide(register("live"), clock(2000)).unwrap();
    let reboot = ClockSample {
        boot_id: "boot-2".into(),
        boot_ms: 3,
        ..clock(4000)
    };
    assert!(lookup(&mut a, "live", reboot.clone()).is_err());
    assert_eq!(
        phase(lookup(&mut a, "r", reboot.clone()).unwrap()),
        Phase::Cancelled
    );
    let d = lookup(
        &mut a,
        "live",
        ClockSample {
            continuity: Some(BootContinuity {
                previous_boot_id: "boot-1".into(),
                previous_boot_ms: 54_000,
            }),
            ..reboot
        },
    )
    .unwrap();
    assert_eq!(d.remaining_ms, Some(8000));
}
#[test]
fn uncertain_write_stops_replies_and_restored_evidence_must_match() {
    let lab = Lab::new();
    let mut a = lab.create();
    let t = start(&mut a);
    let registered = lookup(&mut a, "r", clock(0)).unwrap().checkpoint;
    let path = lab.0.join("ha-authority.json");
    let old = fs::read(&path).unwrap();
    fs::create_dir(lab.0.join("state.tmp")).unwrap();
    assert!(a.decide(activate(&t), clock(1)).is_err());
    assert_eq!(fs::read(&path).unwrap(), old);
    fs::remove_dir(lab.0.join("state.tmp")).unwrap();
    assert_eq!(
        phase(lookup(&mut a, "r", clock(1)).unwrap()),
        Phase::Registered
    );
    a.store.fail_directory_sync = true;
    assert!(a.decide(activate(&t), clock(2)).is_err());
    assert!(lookup(&mut a, "r", clock(3)).is_err());
    assert!(a.decide(promote(1, Some("A"), "B"), clock(3)).is_err());
    drop(a);
    assert!(lab.open(&registered).is_err());
    // 在另一个目录重放独立核实的决定，不从待恢复的磁盘推导可信证据。
    let witness = Lab::new();
    let mut reference = witness.create();
    let receipt = start(&mut reference);
    let expected = reference
        .decide(activate(&receipt), clock(2))
        .unwrap()
        .checkpoint;
    let mut store = Store::open_existing(&lab.0).unwrap();
    store.fail_directory_sync = true;
    assert!(Authority::open(store, &expected).is_err());
    let mut a = lab.open(&expected).unwrap();
    assert_eq!(
        phase(lookup(&mut a, "r", clock(3)).unwrap()),
        Phase::Pending
    );
    drop(a);
    fs::write(&path, &old).unwrap();
    assert!(lab.open(&expected).is_err());
    assert_eq!(fs::read(&path).unwrap(), old);
}

#[test]
fn overflows_do_not_reserve_a_version() {
    let lab = Lab::new();
    let mut a = lab.create();
    let mut huge = register("r");
    if let Command::Register { seconds, .. } = &mut huge {
        *seconds = u64::MAX;
    }
    assert!(a.decide(huge, clock(0)).is_err());
    assert!(
        a.decide(
            register("r"),
            ClockSample {
                boot_ms: u64::MAX,
                ..clock(0)
            }
        )
        .is_err()
    );
    assert!(
        a.decide(
            register("r"),
            ClockSample {
                wall_ms: u64::MAX,
                ..clock(0)
            }
        )
        .is_err()
    );
    assert_eq!(start(&mut a).candidate.version, 48);
}

#[test]
fn simultaneous_registrations_have_one_winner() {
    use std::sync::{Barrier, Mutex};
    let lab = Lab::new();
    let a = Mutex::new(lab.create());
    let start = Barrier::new(2);
    let results = std::thread::scope(|s| {
        let spawn = |id: &'static str| {
            s.spawn(|| {
                start.wait();
                a.lock().unwrap().decide(register(id), clock(0))
            })
        };
        let one = spawn("one");
        let two = spawn("two");
        [one.join().unwrap(), two.join().unwrap()]
    });
    let winners: Vec<_> = results.into_iter().filter_map(Result::ok).collect();
    assert_eq!(winners.len(), 1);
    assert_eq!(winners[0].high_water, 48);
    assert!(Store::open_existing(&lab.0).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_boot_clock_survives_process_restart() {
    // 仅测试子进程继承这些变量。在新进程中重开磁盘并读取同次启动周期的时钟。
    const DIR: &str = "ROUTEROS_AUTHORITY_CLOCK_TEST_DIR";
    const PROOF: &str = "ROUTEROS_AUTHORITY_CLOCK_TEST_CHECKPOINT";
    if let (Some(dir), Ok(proof)) = (std::env::var_os(DIR), std::env::var(PROOF)) {
        let checkpoint = serde_json::from_str(&proof).unwrap();
        let mut a = Authority::open(
            Store::open_existing(std::path::Path::new(&dir)).unwrap(),
            &checkpoint,
        )
        .unwrap();
        let mut now = ClockSample::linux().unwrap();
        now.wall_ms = 0; // 强制只靠跨进程的开机计时判定。
        let d = lookup(&mut a, "linux", now).unwrap();
        assert_eq!(phase(d), Phase::Expired);
        return;
    }
    let lab = Lab::new();
    let mut a = lab.create();
    let mut cmd = register("linux");
    if let Command::Register { seconds, .. } = &mut cmd {
        *seconds = 1
    }
    let d = a.decide(cmd, ClockSample::linux().unwrap()).unwrap();
    drop(a);
    std::thread::sleep(std::time::Duration::from_millis(1050));
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "ha::authority::tests::linux_boot_clock_survives_process_restart",
        ])
        .env(DIR, &lab.0)
        .env(PROOF, serde_json::to_string(&d.checkpoint).unwrap())
        .status()
        .unwrap();
    assert!(child.success());
}

#[test]
fn historical_lookup_observes_wall_deadline_of_active_transaction() {
    let lab = Lab::new();
    let mut a = lab.create();
    let old = start(&mut a);
    a.decide(cancel(&old, Phase::Registered), clock(0)).unwrap();
    let t = a
        .decide(register("live"), clock(0))
        .unwrap()
        .record
        .unwrap()
        .ticket;
    a.decide(activate(&t), clock(1)).unwrap();
    // 查询旧请求时墙钟先到 D，随后回拨。当前候选也已过期。
    assert_eq!(
        phase(
            lookup(
                &mut a,
                "r",
                ClockSample {
                    wall_ms: t.deadline_ms,
                    ..clock(2)
                }
            )
            .unwrap()
        ),
        Phase::Cancelled
    );
    assert!(a.decide(confirm(&t, primary()), clock(3)).is_err());
    assert_eq!(
        phase(lookup(&mut a, "live", clock(3)).unwrap()),
        Phase::Expired
    );
}

#[test]
fn retry_clock_write_before_accepting_confirmation() {
    let lab = Lab::new();
    let mut a = lab.create();
    let t = start(&mut a);
    a.decide(activate(&t), clock(1)).unwrap();
    fs::create_dir(lab.0.join("state.tmp")).unwrap();
    assert!(
        a.decide(
            Command::Tick,
            ClockSample {
                wall_ms: t.deadline_ms,
                ..clock(2)
            }
        )
        .is_err()
    );
    fs::remove_dir(lab.0.join("state.tmp")).unwrap();
    assert!(a.decide(confirm(&t, primary()), clock(3)).is_err());
    assert_eq!(
        phase(lookup(&mut a, "r", clock(3)).unwrap()),
        Phase::Expired
    );
}

#[test]
fn tick_reports_the_transaction_that_expired() {
    let lab = Lab::new();
    let mut a = lab.create();
    let t = start(&mut a);
    let d = a.decide(Command::Tick, clock(10_000)).unwrap();
    assert_eq!(d.remaining_ms, None);
    let record = d.record.unwrap();
    assert_eq!(record.phase, Phase::Expired);
    assert_eq!(record.ticket, t);
}

#[test]
fn receipts_bind_peer_cluster_and_both_image_identities() {
    let lab = Lab::new();
    let mut a = lab.create();
    let t = start(&mut a);
    let Command::Activate { receipt, .. } = activate(&t) else {
        unreachable!()
    };
    let mut invalid = vec![receipt.clone(); 5];
    invalid[0].node = "A".into();
    invalid[1].ticket.origin.cluster = "other".into();
    invalid[2].ticket.candidate.digest = [3; 32];
    invalid[3].ticket.deadline_ms += 1;
    invalid[4].ticket.base.version += 1;
    for receipt in invalid {
        assert!(
            a.decide(
                Command::Activate {
                    caller: primary(),
                    receipt
                },
                clock(1)
            )
            .is_err()
        );
    }
    assert_eq!(
        phase(lookup(&mut a, "r", clock(1)).unwrap()),
        Phase::Registered
    );
    let d = a.decide(activate(&t), clock(1)).unwrap();
    drop(a);
    let mut a = lab.open(&d.checkpoint).unwrap();
    let d = a.decide(confirm(&t, primary()), clock(2)).unwrap();
    assert_eq!(d.confirmed, t.candidate);
    assert!(a.decide(register("stale-baseline"), clock(2)).is_err());
}

#[test]
fn exhausted_counter_never_wraps_or_grants_a_new_version() {
    let lab = Lab::new();
    let mut a = Authority::create(
        Store::open(&lab.0).unwrap(),
        "lab".into(),
        ["A".into(), "B".into()],
        baseline(),
        u64::MAX,
    )
    .unwrap();
    assert!(a.decide(register("unowned"), clock(0)).is_err());
    let d = a.decide(promote(0, None, "A"), clock(0)).unwrap();
    assert!(a.decide(register("overflow"), clock(0)).is_err());
    assert_eq!(
        a.decide(Command::Tick, clock(0)).unwrap().checkpoint,
        d.checkpoint
    );
}
