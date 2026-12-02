//! 真实 FRR 与 Rust 管理服务使用独立网络命名空间、socket 目录及状态目录。
#![cfg(target_os = "linux")]
use std::process::Command;

#[test]
#[ignore = "requires isolated Linux networking and FRRouting 8.4.4"]
fn ospf_transaction() {
    run("transaction");
}
#[test]
#[ignore = "requires isolated Linux networking and FRRouting 8.4.4"]
fn ospf_forwarding() {
    run("forwarding");
}
#[test]
#[ignore = "requires isolated Linux networking and FRRouting 8.4.4"]
fn ospf_partial_failure() {
    run("partial_failure");
}
fn run(case: &str) {
    let status = Command::new("unshare")
        .args([
            "--net",
            "python3",
            "-B",
            "tests/ospf/lab.py",
            case,
            env!("CARGO_BIN_EXE_routeros"),
        ])
        .status()
        .unwrap();
    assert!(status.success());
}
