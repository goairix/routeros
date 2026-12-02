//! 在隔离 Linux 网络中验证两个运营商出口，测试进程和探测器位于同一被测命名空间。
#![cfg(target_os = "linux")]
use routeros::wan::{Path, probe::Round};
use std::{
    process::Command,
    time::{Duration, Instant},
};

#[test]
#[ignore = "called inside the WAN lab namespace"]
fn wan_probe_sample() {
    let Ok(raw) = std::env::var("WAN_SAMPLE") else {
        return;
    };
    let path: Path = serde_json::from_str(&raw).unwrap();
    let result = Round::start(&path, usize::from(path.dev == "wan2"), 1, 3, Instant::now());
    let expected = std::env::var("WAN_EXPECT").unwrap();
    if expected == "bind-error" {
        assert!(result.is_err());
        return;
    }
    let mut round = result.unwrap();
    loop {
        if let Some(replies) = round.poll(Instant::now()).unwrap() {
            assert_eq!(replies, [expected == "up"; 3], "{path:?}");
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[ignore = "requires isolated Linux network namespaces"]
fn wan_probe_binding() {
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

#[test]
#[ignore = "called inside the WAN lab namespace"]
fn wan_install_sample() {
    let Ok(raw) = std::env::var("WAN_NODE") else {
        return;
    };
    let node: routeros::wan::Node = serde_json::from_str(&raw).unwrap();
    let exits: [[bool; 2]; 2] = serde_json::from_str(&std::env::var("WAN_EXITS").unwrap()).unwrap();
    let before: routeros::wan::linux::Plane = serde_json::from_slice(
        &std::fs::read("/tmp/wan-plane.json").unwrap_or_else(|_| b"{}".to_vec()),
    )
    .unwrap();
    let after = routeros::wan::linux::Plane::build(&node, exits).unwrap();
    routeros::wan::linux::transition(&before, &after, false).unwrap();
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
