//! 在隔离的 Linux 网络里，用独立运营商 FRR 检查企业节点实际发布的路由。
#![cfg(target_os = "linux")]
use routeros::protocols::bgp::{Instance, frr::commands};
use serde_json::json;
use std::process::{Command, Stdio};

#[test]
#[ignore = "requires Linux namespaces and FRR 8.4.4"]
fn ebgp_policy() {
    let mut neighbors = vec![];
    for i in 1..=2 {
        for (address, prefix) in [
            (format!("10.81.{i}.2"), "198.51.100.0/24"),
            (format!("fd81:{i}::2"), "2001:db8:81::/48"),
        ] {
            let import = if i == 2 { vec![prefix] } else { vec![] };
            let export = if i == 1 { vec![prefix] } else { vec![] };
            neighbors.push(
                json!({"address":address,"remote_as":65020+i,"import":import,"export":export}),
            );
        }
    }
    let instance: Instance = serde_json::from_value(
        json!({"local_as":65010,"router_id":"192.0.2.30","neighbors":neighbors}),
    )
    .unwrap();
    let mut child = Command::new("unshare")
        .args([
            "--net",
            "python3",
            "-B",
            "tests/bgp/lab.py",
            "policy",
            env!("CARGO_BIN_EXE_routeros"),
        ])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(
        child.stdin.take().unwrap(),
        &json!({"commands":commands(&instance,true,&["wan1".into(),"wan2".into()].into()).unwrap(),"instance":instance}),
    )
    .unwrap();
    assert!(child.wait().unwrap().success());
}

fn service_case(case: &str) {
    assert!(
        Command::new("unshare")
            .args([
                "--net",
                "python3",
                "-B",
                "tests/bgp/lab.py",
                case,
                env!("CARGO_BIN_EXE_routeros")
            ])
            .status()
            .unwrap()
            .success()
    );
}
#[test]
#[ignore = "requires Linux namespaces and FRR 8.4.4"]
fn ebgp_transaction() {
    service_case("transaction");
}
#[test]
#[ignore = "requires Linux namespaces and FRR 8.4.4"]
fn ebgp_forwarding() {
    service_case("forwarding");
}

#[test]
#[ignore = "requires Linux namespaces and FRR 8.4.4"]
fn ebgp_interrupted_mixed_transaction() {
    service_case("interrupted");
}

#[test]
#[ignore = "requires Linux namespaces and FRR 8.4.4"]
fn ebgp_ospf_supporting_paths() {
    service_case("interior");
}
