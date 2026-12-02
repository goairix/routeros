//! 在隔离 Linux 网络中验证两个运营商出口，测试进程和探测器位于同一被测命名空间。
#![cfg(target_os = "linux")]
use routeros::wan::{Path, probe::Round};
use std::{
    process::Command,
    time::{Duration, Instant},
};

fn wan_probe_sample(raw: &str) {
    let path: Path = serde_json::from_str(raw).unwrap();
    let result = Round::start(&path, usize::from(path.dev == "wan2"), 1, 3, Instant::now());
    let expected = std::env::var("WAN_EXPECT").unwrap();
    if expected == "bind-error" {
        assert!(result.is_err());
        return;
    }
    let mut round = result.unwrap();
    loop {
        if let Some(replies) = round.poll(Instant::now()).unwrap() {
            let want = if expected == "partial" {
                [false, true, true]
            } else {
                [expected == "up"; 3]
            };
            assert_eq!(replies, want, "{path:?}");
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[ignore = "requires isolated Linux network namespaces"]
fn wan_probe_binding() {
    if let Ok(raw) = std::env::var("WAN_SAMPLE") {
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        return wan_probe_sample(&raw);
    }
    assert!(
        Command::new("unshare")
            .args([
                "--mount",
                "--net",
                "--propagation",
                "private",
                "python3",
                "-B",
                "tests/wan/lab.py"
            ])
            .arg(std::env::current_exe().unwrap())
            .status()
            .unwrap()
            .success()
    );
}

#[test]
#[ignore = "requires isolated Linux network namespaces"]
fn wan_dataplane() {
    if let Ok(raw) = std::env::var("WAN_NODE") {
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        return wan_install_sample(&raw);
    }
    assert!(
        Command::new("unshare")
            .args([
                "--mount",
                "--net",
                "--propagation",
                "private",
                "python3",
                "-B",
                "tests/wan/lab.py"
            ])
            .arg(std::env::current_exe().unwrap())
            .arg("dataplane")
            .status()
            .unwrap()
            .success()
    );
}

fn wan_install_sample(raw: &str) {
    let node: routeros::wan::Node = serde_json::from_str(raw).unwrap();
    let exits: [[bool; 2]; 2] = serde_json::from_str(&std::env::var("WAN_EXITS").unwrap()).unwrap();
    let before: routeros::wan::linux::Plane = serde_json::from_slice(
        &std::fs::read("/tmp/wan-plane.json").unwrap_or_else(|_| b"{}".to_vec()),
    )
    .unwrap();
    let after = routeros::wan::linux::Plane::build(&node, exits).unwrap();
    routeros::wan::linux::transition(&before, &after).unwrap();
    std::fs::write("/tmp/wan-plane.json", serde_json::to_vec(&after).unwrap()).unwrap();
}

#[test]
#[ignore = "requires Linux namespaces and conntrack-tools"]
fn wan_transaction() {
    assert!(
        Command::new("unshare")
            .args([
                "--mount",
                "--net",
                "--propagation",
                "private",
                "python3",
                "-B",
                "tests/wan/lab.py"
            ])
            .arg(env!("CARGO_BIN_EXE_routeros"))
            .arg("transaction")
            .status()
            .unwrap()
            .success()
    );
}

#[test]
#[ignore = "requires isolated Linux namespaces, nftables and conntrackd"]
fn wan_stateful_handoff() {
    assert!(
        Command::new("unshare")
            .args([
                "--mount",
                "--net",
                "--propagation",
                "private",
                "python3",
                "-B",
                "tests/wan/handoff.py"
            ])
            .arg(env!("CARGO_BIN_EXE_routeros"))
            .status()
            .unwrap()
            .success()
    );
}

#[test]
#[ignore = "requires Linux namespaces and FRR 8.4.4"]
fn wan_dynamic_routes() {
    assert!(
        Command::new("unshare")
            .args([
                "--net",
                "python3",
                "-B",
                "tests/bgp/lab.py",
                "wan_interior",
                env!("CARGO_BIN_EXE_routeros")
            ])
            .status()
            .unwrap()
            .success()
    );
}
