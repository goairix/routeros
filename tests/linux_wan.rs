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
    let result = Round::start(&path, 1, 3, Instant::now());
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
