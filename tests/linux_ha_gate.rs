//! 真实进程与双栈业务包验收。拓扑仅存在于新建的实验网络命名空间。
#![cfg(target_os = "linux")]
use routeros::ha::gate::ForwardGate;
use std::{
    io::{BufRead, Write},
    process::Command,
    time::{Duration, Instant},
};

fn run(case: &str) {
    if let Ok(ns) = std::env::var("ROUTEROS_TEST_GATE_WORKER") {
        let term = std::env::var("ROUTEROS_GATE_TERM")
            .unwrap()
            .parse()
            .unwrap();
        let gate = ForwardGate::acquire(&ns).unwrap();
        for line in std::io::stdin().lock().lines() {
            let line = line.unwrap();
            let result = match line.as_str() {
                "confirmed" => gate.confirmed(term),
                "candidate" => gate.candidate(term, 42, Instant::now() + Duration::from_secs(4)),
                "stale" => gate.candidate(term, 41, Instant::now() + Duration::from_secs(4)),
                "short" => gate.candidate(term, 44, Instant::now() + Duration::from_millis(800)),
                "delayed" => gate.candidate(term, 45, Instant::now() + Duration::from_millis(800)),
                "expired" => gate.candidate(term, 43, Instant::now()),
                "close" => gate.close(),
                _ => panic!("unknown worker command"),
            };
            println!("GATE {}", if result.is_ok() { "OK" } else { "ERROR" });
            std::io::stdout().flush().unwrap();
        }
        return;
    }
    let result = Command::new("unshare")
        .args([
            "--net",
            "python3",
            "tests/ha/gate_lab.py",
            case,
            env!("CARGO_BIN_EXE_routeros"),
        ])
        .arg(std::env::current_exe().unwrap())
        .status()
        .unwrap();
    assert!(result.success());
}
#[test]
#[ignore = "requires isolated Linux nftables and network namespaces"]
fn paused_manager_stops_transit() {
    run("paused_manager_stops_transit")
}
#[test]
#[ignore = "requires isolated Linux nftables and network namespaces"]
fn old_owner_stays_isolated() {
    run("old_owner_stays_isolated")
}

#[test]
#[ignore = "requires isolated Linux nftables and network namespaces"]
fn node_cli_timed_configuration() {
    run("node_cli_timed_configuration")
}
