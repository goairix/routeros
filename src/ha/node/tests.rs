//! 使用真实仲裁状态机和节点快照，故障只注入复制回执、仲裁回包和转发执行器。
use super::*;
use crate::store::Store;

#[test]
fn lost_stage_receipt_seals_registration() {
    let mut lab = Lab::new();
    lab.node.io.fail_stage = true;
    assert!(
        lab.commit("commit1", 20)
            .unwrap_err()
            .to_string()
            .contains("staging failed")
    );
    lab.node.io.fail_stage = false;
    assert!(lab.commit("commit1", 20).is_err());
    assert_eq!(lab.commit("commit2", 20).unwrap()["pending_id"], 2);
}
#[test]
fn lost_activation_and_confirmation_use_original_request() {
    let mut lab = Lab::new();
    lab.node.io.lose = Some("activate");
    assert!(
        lab.commit("c1", 20)
            .unwrap_err()
            .to_string()
            .contains("待核实")
    );
    assert_eq!(lab.commit("c1", 20).unwrap()["pending_id"], 1);
    assert!(lab.commit("c1", 21).is_err());
    lab.node.io.lose = Some("confirm");
    assert!(
        lab.node
            .confirm("ack", 1)
            .unwrap_err()
            .to_string()
            .contains("待核实")
    );
    assert_eq!(lab.node.confirm("ack", 1).unwrap()["confirmed_version"], 1);
    assert!(lab.node.confirm("ack", 2).is_err());
    assert!(lab.commit("ack", 20).is_err());
}

use crate::ha::authority::{Authority, ClockSample};
use std::{cell::Cell, fs, path::PathBuf, rc::Rc};
struct Fake {
    authority: Authority,
    standby: Replica,
    fail_apply: Rc<Cell<bool>>,
    fail_stage: bool,
    lose: Option<&'static str>,
    offline: bool,
    clock: u64,
    gate: Rc<Cell<Option<u64>>>,
}
impl Peers for Fake {
    fn decide(&mut self, c: Command) -> Result<Decision> {
        if self.offline {
            return Err(err("arbiter unavailable"));
        }
        let tag = match &c {
            Command::Register { .. } => "register",
            Command::Activate { .. } => "activate",
            Command::ConfirmAs { .. } => "confirm",
            _ => "other",
        };
        let d = self.authority.decide(
            c,
            ClockSample {
                wall_ms: 1_000_000 + self.clock,
                boot_ms: self.clock,
                boot_id: "boot".into(),
                continuity: None,
            },
        )?;
        if self.lose == Some(tag) {
            self.lose = None;
            return Err(err("reply lost after durable decision"));
        }
        Ok(d)
    }
    fn replicate(&mut self, t: &Ticket, b: &[u8], c: &[u8]) -> Result<Receipt> {
        if let Some(old) = self.standby.staged().cloned() {
            let d = self.decide(Command::Probe { id: old.request })?;
            self.standby.finish(&d.record.unwrap())?;
        }
        let r = self.standby.stage(t, b, c)?;
        if self.fail_stage {
            return Err(err("receipt lost"));
        }
        Ok(r)
    }
    fn gate(&self, _: u64) -> Result<Box<dyn Gate>> {
        Ok(Box::new(TestGate(
            self.gate.clone(),
            self.fail_apply.clone(),
        )))
    }
}
struct TestGate(Rc<Cell<Option<u64>>>, Rc<Cell<bool>>);
impl Gate for TestGate {
    fn close(&self) -> Result<()> {
        self.0.set(None);
        Ok(())
    }
    fn prepare(&self, _: u64, _: u64, _: Instant) -> Result<()> {
        self.close()
    }
    fn release(&self, _: u64, p: Option<(u64, Instant)>) -> Result<()> {
        if p.is_some() && self.1.replace(false) {
            return Err(err("injected application readback failure"));
        }
        self.0.set(Some(p.map_or(0, |v| v.0)));
        Ok(())
    }
}
struct Lab {
    root: PathBuf,
    node: Node<Fake>,
}
impl Lab {
    fn new() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "ha-node-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let base = ConfigImage::encode(&Config::new(), &[]).unwrap();
        let id = ImageRef {
            version: 0,
            digest: digest(&base),
        };
        let arb = root.join("arb");
        let authority = Authority::create(
            Store::open(&arb).unwrap(),
            "lab".into(),
            ["A".into(), "B".into()],
            id,
            0,
        )
        .unwrap();
        let make = |n: &str, p: &str| {
            Replica::create(
                Store::open(&root.join(n)).unwrap(),
                "lab",
                n,
                p,
                id,
                &base,
                0,
            )
            .unwrap()
        };
        let mut a = make("A", "B");
        a.bind_coordinator(&arb).unwrap();
        let mut io = Fake {
            authority,
            standby: make("B", "A"),
            fail_apply: Rc::new(Cell::new(false)),
            fail_stage: false,
            lose: None,
            offline: false,
            clock: 50,
            gate: Rc::new(Cell::new(None)),
        };
        let role = io.decide(Command::Tick).unwrap().role;
        io.decide(Command::Handover {
            previous: role,
            next: "A".into(),
        })
        .unwrap();
        Self {
            root,
            node: Node::new("A".into(), io, Arc::new(Mutex::new(a)), Journal::new(&arb)),
        }
    }
    fn commit(&mut self, id: &str, s: u64) -> Result<Value> {
        self.node
            .commit(id, serde_json::from_str(r#"{"name":"office"}"#)?, s)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn offline_expiry_distinguishes_unsent_and_in_flight_confirmation() {
    for confirm in [false, true] {
        let mut lab = Lab::new();
        lab.commit("pending", 20).unwrap();
        if confirm {
            lab.node.io.lose = Some("confirm");
            assert!(lab.node.confirm("ack", 1).is_err());
        }
        lab.node.io.offline = true;
        let now = Instant::now();
        lab.node.bounds = Some(Bounds {
            early: now,
            late: now + Duration::from_secs(1),
        });
        assert!(lab.node.tick().is_err());
        assert_eq!(lab.node.log.applied.unwrap().version, 1);
        assert_eq!(lab.node.io.gate.get(), None);
        lab.node.bounds = Some(Bounds {
            early: now,
            late: now,
        });
        assert!(lab.node.tick().is_err());
        assert_eq!(
            lab.node.log.applied.unwrap().version,
            if confirm { 1 } else { 0 }
        );
        assert_eq!(lab.node.io.gate.get(), if confirm { None } else { Some(0) });
        lab.node.io.offline = false;
        lab.node.io.clock += 21_000;
        lab.node.tick().unwrap();
        assert_eq!(
            lab.node.current.as_ref().unwrap().confirmed.version,
            if confirm { 1 } else { 0 }
        );
    }
}

#[test]
fn failed_candidate_application_cancels_and_restores_baseline() {
    let mut lab = Lab::new();
    lab.node.io.fail_apply.set(true);
    assert!(lab.commit("bad", 20).is_err());
    let d = lab.node.probe("bad").unwrap();
    assert_eq!(d.record.unwrap().phase, Phase::Cancelled);
    lab.node.tick().unwrap();
    assert_eq!(lab.node.log.applied.unwrap().version, 0);
    assert_eq!(lab.node.io.gate.get(), Some(0));
}

#[test]
fn registration_without_activation_intent_is_sealed_after_restart() {
    let mut lab = Lab::new();
    lab.node.io.lose = Some("register");
    assert!(lab.commit("abandoned", 20).is_err());
    lab.node.current = None;
    lab.node.open = None;
    lab.node.bounds = None;
    lab.node.log = lock(&lab.node.replica)
        .unwrap()
        .store()
        .read_ha(HaSnapshot::Node)
        .unwrap();
    lab.node.tick().unwrap();
    assert_eq!(
        lab.node.probe("abandoned").unwrap().record.unwrap().phase,
        Phase::Cancelled
    );
    assert!(lab.commit("abandoned", 20).is_err());
}
