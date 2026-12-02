//! 通过真实 CLI 检查三目录引导和单机入口的互斥。
use routeros::store::Store;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

struct Lab {
    root: PathBuf,
    a: PathBuf,
    b: PathBuf,
    arb: PathBuf,
    cfg: PathBuf,
}
impl Lab {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "rb{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&root).unwrap();
        let lab = Self {
            a: root.join("a"),
            b: root.join("b"),
            arb: root.join("arb"),
            cfg: root.join("cluster.json"),
            root,
        };
        lab.write_config("lab");
        lab
    }
    fn write_config(&self, cluster: &str) {
        fs::write(&self.cfg,json!({"cluster":cluster,"arbiter_dir":self.arb,"nodes":[{"id":"A","dir":self.a,"ports":["a-lan","a-wan"]},{"id":"B","dir":self.b,"ports":["b-lan","b-wan"]}]}).to_string()).unwrap();
    }
    fn init(&self) -> Output {
        command(&self.arb)
            .args(["ha", "init", "--config"])
            .arg(&self.cfg)
            .output()
            .unwrap()
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn command(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_routeros"));
    c.arg("--state-dir").arg(dir);
    c
}
fn snapshot(dir: &Path, id: u64, last: u64, n: u64) -> String {
    let _guard = Store::open(dir).unwrap();
    let raw = format!(
        r#"{{"confirmed":{{"id":{id},"config":{{"n":{n}}}}},"last_id":{last},"pending":null}}"#
    );
    fs::write(dir.join("state.json"), &raw).unwrap();
    raw
}
fn success(o: Output) {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr))
}
fn fails(o: Output, reason: &str) {
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains(reason),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn invalid_fence_names_are_rejected_before_binding_nodes() {
    let lab = Lab::new();
    let mut config: Value = serde_json::from_slice(&fs::read(&lab.cfg).unwrap()).unwrap();
    for (fencer, a, b) in [
        ("lab-f", None, Some("b")),
        ("../f", Some("a"), Some("b")),
        ("a", Some("a"), Some("b")),
        ("lab-f", Some("a"), Some("a")),
    ] {
        config["fence_netns"] = json!(fencer);
        config["nodes"][0]["netns"] = json!(a);
        config["nodes"][1]["netns"] = json!(b);
        fs::write(&lab.cfg, config.to_string()).unwrap();
        fails(lab.init(), "fencing requires");
        assert!(!lab.a.exists() && !lab.b.exists() && !lab.arb.exists());
    }
}

#[test]
fn empty_standby_private_arbiter_and_missing_database() {
    let lab = Lab::new();
    let old = snapshot(&lab.a, 41, 47, 3);
    success(lab.init());
    success(lab.init());
    let backup: Value =
        serde_json::from_slice(&fs::read(lab.a.join("ha-backup.json")).unwrap()).unwrap();
    assert_eq!(backup["state"]["original"], old);
    fails(command(&lab.b).arg("serve").output().unwrap(), "HA");
    let mut arb = command(&lab.arb)
        .args(["ha", "arbiter"])
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(3);
    let status = loop {
        let out = command(&lab.arb).arg("status").output().unwrap();
        if out.status.success() {
            break serde_json::from_slice::<Value>(&out.stdout).unwrap();
        }
        if arb.try_wait().unwrap().is_some() || Instant::now() > end {
            let _ = arb.kill();
            let _ = arb.wait();
            panic!("arbiter status unavailable")
        }
        std::thread::sleep(Duration::from_millis(10))
    };
    arb.kill().unwrap();
    arb.wait().unwrap();
    assert_eq!(status["high_water"], 47);
    assert_eq!(status["confirmed_version"], 41);
    assert!(status["role"]["owner"].is_null());
    fs::remove_file(lab.arb.join("ha-authority.json")).unwrap();
    fails(lab.init(), "database missing");
    assert!(!lab.arb.join("ha-authority.json").exists());
    assert!(
        !command(&lab.arb)
            .args(["ha", "arbiter"])
            .output()
            .unwrap()
            .status
            .success()
    );
}
#[test]
fn conflict_and_locked_node_preserve_both_histories() {
    let lab = Lab::new();
    let old = snapshot(&lab.a, 41, 47, 1);
    snapshot(&lab.b, 41, 48, 2);
    fails(lab.init(), "baseline");
    assert_eq!(fs::read_to_string(lab.a.join("state.json")).unwrap(), old);
    assert!(!lab.a.join("ha-backup.json").exists());
    snapshot(&lab.b, 41, 53, 1);
    let held = Store::open_existing(&lab.b).unwrap();
    fails(lab.init(), "lock");
    drop(held);
    success(lab.init());
    let manifest: Value =
        serde_json::from_slice(&fs::read(lab.arb.join("ha-bootstrap.json")).unwrap()).unwrap();
    assert_eq!(manifest["state"]["high_water"], 53);
    lab.write_config("different");
    assert!(!lab.init().status.success());
}

#[test]
fn interrupted_bootstrap_resumes_at_every_persistent_boundary() {
    // 在独立临时目录还原每个原子替换刚完成时的磁盘状态，无须给生产 CLI 加故障开关。
    for persisted in 0..=7 {
        let l = Lab::new();
        let old = snapshot(&l.a, 41, 47, 2);
        success(l.init());
        let journal = l.arb.join("ha-bootstrap.json");
        let mut m: Value = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
        m["state"]["complete"] = false.into();
        fs::write(&journal, serde_json::to_vec(&m).unwrap()).unwrap();
        let writes = [
            l.arb.join("ha-authority.json"),
            l.a.join("ha-backup.json"),
            l.a.join("state.json"),
            l.a.join("ha-replica.json"),
            l.b.join("ha-backup.json"),
            l.b.join("state.json"),
            l.b.join("ha-replica.json"),
        ];
        for dst in &writes[persisted..] {
            if dst == &l.a.join("state.json") {
                fs::write(dst, &old).unwrap();
            } else {
                fs::remove_file(dst).unwrap();
            }
        }
        if persisted > 1 {
            fails(command(&l.a).arg("serve").output().unwrap(), "HA");
        }
        fails(
            command(&l.arb).args(["ha", "arbiter"]).output().unwrap(),
            "incomplete",
        );
        success(l.init());
        let r: Value = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
        assert_eq!(r["state"]["complete"], true);
        assert_eq!(r["state"]["sources"], m["state"]["sources"]);
        success(l.init());
    }
}

#[test]
fn pending_snapshot_and_damaged_binding_are_preserved() {
    let l = Lab::new();
    let old = snapshot(&l.a, 41, 47, 1);
    let mut pending: Value = serde_json::from_str(&old).unwrap();
    pending["pending"] = json!({"version":{"id":47,"config":{}},"deadline_ms":1});
    fs::write(l.a.join("state.json"), pending.to_string()).unwrap();
    fails(l.init(), "pending");
    assert!(!l.arb.join("ha-bootstrap.json").exists());
    assert_eq!(
        fs::read_to_string(l.a.join("state.json")).unwrap(),
        pending.to_string()
    );
    fs::write(l.a.join("state.json"), old).unwrap();
    success(l.init());
    fs::write(l.a.join("state.json"), "broken").unwrap();
    fails(l.init(), "binding");
    fails(command(&l.a).arg("serve").output().unwrap(), "HA");
    assert_eq!(
        fs::read_to_string(l.a.join("state.json")).unwrap(),
        "broken"
    );
}

#[test]
fn completed_bootstrap_never_recreates_a_missing_node() {
    let l = Lab::new();
    success(l.init());
    fs::rename(&l.b, l.root.join("offline-b")).unwrap();
    assert!(!l.init().status.success());
    assert!(!l.b.exists(), "missing node directory recreated");
}

#[test]
fn stale_incomplete_manifest_cannot_recreate_authority_after_binding() {
    let l = Lab::new();
    success(l.init());
    let journal = l.arb.join("ha-bootstrap.json");
    let mut m: Value = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
    m["state"]["complete"] = false.into();
    fs::write(journal, m.to_string()).unwrap();
    fs::rename(
        l.arb.join("ha-authority.json"),
        l.root.join("offline-authority"),
    )
    .unwrap();
    assert!(!l.init().status.success());
    assert!(!l.arb.join("ha-authority.json").exists());
}

#[test]
fn legacy_node_journal_is_migrated_once_and_missing_intent_is_not_recreated() {
    let lab = Lab::new();
    success(lab.init());
    let path = lab.a.join("ha-node.json");
    fs::remove_file(&path).unwrap();
    let start = || command(&lab.arb).args(["ha", "arbiter"]).output().unwrap();
    assert!(!start().status.success());
    assert!(!path.exists());

    // 旧版引导的副本没有协调器启用标记，在已绑定目录中生成一次初始日志。
    let replica = lab.a.join("ha-replica.json");
    let mut state: Value = serde_json::from_slice(&fs::read(&replica).unwrap()).unwrap();
    state["state"]
        .as_object_mut()
        .unwrap()
        .remove("coordinated");
    fs::write(replica, serde_json::to_vec(&state).unwrap()).unwrap();
    let mut arb = command(&lab.arb).args(["ha", "arbiter"]).spawn().unwrap();
    let end = Instant::now() + Duration::from_secs(3);
    while !lab.arb.join("control.sock").exists() {
        assert!(arb.try_wait().unwrap().is_none() && Instant::now() < end);
        std::thread::sleep(Duration::from_millis(10));
    }
    arb.kill().unwrap();
    arb.wait().unwrap();
    let journal: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(journal["state"]["arbiter"], json!(lab.arb));
    fs::remove_file(&path).unwrap();
    assert!(!start().status.success());
    assert!(!path.exists());
}
