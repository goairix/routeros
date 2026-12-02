//! 在隔离的 Linux 网络中通过真实节点 CLI、内核选路和路由事件验收 HA 应用与恢复。
#![cfg(target_os = "linux")]
use std::process::Command;

fn run(case: &str) {
    let status = Command::new("unshare")
        .args([
            "--net",
            "python3",
            "-B",
            "tests/ha/route_lab.py",
            case,
            env!("CARGO_BIN_EXE_routeros"),
            "unused",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "{case} failed");
}

#[test]
#[ignore = "requires isolated Linux networking, iproute2 and nftables"]
fn dual_stack_preflight_and_inheritance() {
    run("dual_stack_preflight_and_inheritance")
}

#[test]
#[ignore = "requires isolated Linux networking, iproute2 and nftables"]
fn bootstrap_ownership_and_standby_catchup() {
    run("bootstrap_ownership_and_standby_catchup")
}

#[test]
#[ignore = "requires isolated Linux networking, iproute2 and nftables"]
fn partial_apply_and_external_conflict() {
    run("partial_apply_and_external_conflict")
}

#[test]
#[ignore = "requires isolated Linux networking, iproute2 and nftables"]
fn confirmed_reply_lost_before_restart() {
    run("confirmed_reply_lost_before_restart")
}

#[test]
#[ignore = "requires isolated Linux networking, iproute2 and nftables"]
fn offline_conflict_and_unconfirmed_restart() {
    run("offline_conflict_and_unconfirmed_restart")
}
