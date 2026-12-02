//! 每轮创建独立外层网络命名空间，使用当前 Cargo 构建的 CLI 运行进程级验收。
pub fn run(case: &str) {
    let status = std::process::Command::new("unshare")
        .args([
            "--net",
            "python3",
            "-B",
            "tests/ha/cluster_lab.py",
            case,
            env!("CARGO_BIN_EXE_routeros"),
            "unused",
        ])
        .status()
        .expect("start isolated HA cluster test");
    assert!(status.success(), "cluster case {case} failed");
}
