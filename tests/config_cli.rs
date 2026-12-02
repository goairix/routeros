use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::{fs::DirBuilderExt, net::UnixStream},
    path::PathBuf,
    process::{Child, Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::{Duration, Instant},
};

static N: AtomicUsize = AtomicUsize::new(0);
struct Lab {
    dir: PathBuf,
    child: Option<Child>,
}
impl Lab {
    fn new() -> Self {
        // Keep Unix socket paths below the platform limit even with a long TMPDIR.
        let dir = loop {
            let path = PathBuf::from("/tmp").join(format!(
                "routeros-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => break path,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("creating test directory: {e}"),
            }
        };
        let mut lab = Self { dir, child: None };
        lab.start();
        fs::write(lab.dir.join("input.json"), r#"{"name":"office"}"#).unwrap();
        lab
    }
    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_routeros"));
        c.arg("--state-dir").arg(&self.dir);
        c
    }
    fn start(&mut self) {
        self.child = Some(self.cmd().arg("serve").spawn().unwrap());
        let timeout = Instant::now() + Duration::from_secs(4);
        while !self.cmd().arg("status").output().unwrap().status.success() {
            assert!(
                self.child.as_mut().unwrap().try_wait().unwrap().is_none(),
                "server exited"
            );
            assert!(Instant::now() < timeout, "server startup timed out");
            thread::sleep(Duration::from_millis(15));
        }
    }
    fn rejects_start(&self) -> bool {
        let mut p = self
            .cmd()
            .arg("serve")
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(code) = p.try_wait().unwrap() {
                return !code.success();
            }
            if Instant::now() >= deadline {
                p.kill().unwrap();
                p.wait().unwrap();
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn stop(&mut self) {
        if let Some(mut p) = self.child.take() {
            let _ = p.kill();
            p.wait().unwrap();
        }
    }
    fn run(&self, args: &[&str]) -> Output {
        self.cmd().args(args).output().unwrap()
    }
    fn ok(&self, args: &[&str]) -> Value {
        let r = self.run(args);
        assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
        serde_json::from_slice(&r.stdout).unwrap()
    }
    fn commit(&self, window: &str) -> Value {
        self.ok(&[
            "commit",
            "--file",
            self.dir.join("input.json").to_str().unwrap(),
            "--confirm-within",
            window,
        ])
    }
    fn snapshot(&self) -> Value {
        serde_json::from_slice(&fs::read(self.dir.join("state.json")).unwrap()).unwrap()
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        self.stop();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn rolls_back_with_idle_client_and_no_status_poll() {
    let lab = Lab::new();
    assert_eq!(lab.commit("1s")["pending_id"], 1);
    let mut stalled = UnixStream::connect(lab.dir.join("control.sock")).unwrap();
    stalled.write_all(b"{").unwrap();
    let limit = Instant::now() + Duration::from_secs(2);
    loop {
        let state = lab.snapshot();
        if state["pending"].is_null() {
            assert_eq!(state["confirmed"]["config"], json!({}));
            break;
        }
        assert!(Instant::now() < limit, "autonomous rollback timed out");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn confirmed_config_survives_restart_and_expired_config_rolls_back_before_serving() {
    let mut lab = Lab::new();
    lab.commit("1s");
    assert_eq!(lab.ok(&["confirm", "1"])["confirmed_version"], 1);
    lab.stop();
    lab.start();
    assert_eq!(
        lab.snapshot()["confirmed"]["config"],
        json!({"name":"office"})
    );
    lab.commit("1s");
    lab.stop();
    thread::sleep(Duration::from_millis(1150));
    lab.start();
    assert_eq!(lab.ok(&["status"])["current_version"], 1);
    assert!(lab.snapshot()["pending"].is_null());
    assert_eq!(lab.commit("10s")["pending_id"], 3);
    assert!(!lab.run(&["confirm", "2"]).status.success());
}

#[test]
fn restart_preserves_deadline_and_rolls_back_without_request() {
    let mut lab = Lab::new();
    let pending = lab.commit("3s");
    lab.stop();
    lab.start();
    assert_eq!(lab.ok(&["status"]), pending);
    let limit = Instant::now() + Duration::from_secs(4);
    while !lab.snapshot()["pending"].is_null() {
        assert!(Instant::now() < limit);
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn second_writer_invalid_inputs_and_racing_commits() {
    let lab = Lab::new();
    assert!(!lab.run(&["ha", "promote", "--node", "B"]).status.success());
    lab.ok(&["status"]);
    assert!(lab.rejects_start());
    let file = lab.dir.join("input.json");
    let args = [
        "commit",
        "--file",
        file.to_str().unwrap(),
        "--confirm-within",
        "10s",
    ];
    for invalid in ["[1]", "{", "null"] {
        fs::write(&file, invalid).unwrap();
        assert!(!lab.run(&args).status.success());
    }
    fs::remove_file(&file).unwrap();
    assert!(!lab.run(&args).status.success());
    fs::write(&file, b"{}").unwrap();
    let (a, b) = thread::scope(|s| {
        let a = s.spawn(|| lab.run(&args));
        (lab.run(&args), a.join().unwrap())
    });
    assert_ne!(a.status.success(), b.status.success());
    assert_eq!(lab.ok(&["status"])["pending_id"], 1);
}

#[test]
fn lost_reply_can_be_reconciled_and_corrupt_state_is_preserved() {
    let mut lab = Lab::new();
    let mut client = UnixStream::connect(lab.dir.join("control.sock")).unwrap();
    client
        .write_all(b"{\"commit\":{\"seconds\":10,\"config\":{}}}\n")
        .unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let limit = Instant::now() + Duration::from_secs(2);
    while lab.ok(&["status"])["current_version"] != 1 {
        assert!(Instant::now() < limit);
    }
    drop(client); // Discard the reply without reading it.
    lab.stop();
    let state = lab.dir.join("state.json");
    fs::write(&state, b"{}").unwrap();
    assert!(lab.rejects_start());
    assert_eq!(fs::read(state).unwrap(), b"{}");
}

#[test]
fn startup_preserves_unreadable_snapshot_and_non_socket_endpoint() {
    let mut lab = Lab::new();
    lab.stop();
    let state = lab.dir.join("state.json");
    fs::remove_file(&state).unwrap();
    std::os::unix::fs::symlink("missing-config", &state).unwrap();
    assert!(lab.rejects_start());
    assert!(state.is_symlink());
    fs::remove_file(state).unwrap();
    let sock = lab.dir.join("control.sock");
    fs::remove_file(&sock).unwrap();
    fs::write(&sock, b"existing file").unwrap();
    assert!(lab.rejects_start());
    assert_eq!(fs::read(sock).unwrap(), b"existing file");
}

#[test]
fn large_numbers_survive_socket_snapshot_and_restart() {
    let mut lab = Lab::new();
    fs::write(
        lab.dir.join("input.json"),
        r#"{"nested":[
            {"$serde_json::private::Number":"literal"}
        ],"number":18446744073709551617,"decimal":1.234567890123456789}"#,
    )
    .unwrap();
    lab.commit("10s");
    lab.ok(&["confirm", "1"]);
    lab.stop();
    lab.start();
    let text = fs::read_to_string(lab.dir.join("state.json")).unwrap();
    assert!(
        text.contains("18446744073709551617") && text.contains("1.234567890123456789"),
        "{text}"
    );
}

#[test]
fn legacy_pending_routes_field_stays_opaque_and_unknown_format_is_preserved() {
    let mut lab = Lab::new();
    lab.stop();
    let path = lab.dir.join("state.json");
    let mut snap = json!({"confirmed":{"id":1,"config":{"routes":"application metadata"}},"last_id":2,
        "pending":{"version":{"id":2,"config":{"routes":{"unexpected":true}}},"deadline_ms":1}});
    fs::write(&path, snap.to_string()).unwrap();
    lab.start();
    assert_eq!(lab.ok(&["status"])["current_version"], 1);
    assert_eq!(
        lab.snapshot()["confirmed"]["config"]["routes"],
        "application metadata"
    );
    assert!(lab.snapshot().get("routes").is_none());
    lab.stop();
    snap["routes"] = json!({"format":99,"context":{"boot":"boot","netns":"ns","system":null},"owned":[],"journal":null,"restore_queue":[]});
    fs::write(&path, snap.to_string()).unwrap();
    assert!(lab.rejects_start());
    assert_eq!(lab.snapshot(), snap);
}

/// 使用真实服务验证草稿的基线取自受管记录，过期写入应有明确错误且服务继续可用。
#[test]
fn route_editor_rejects_stale_baseline_and_ignores_legacy_routes() {
    use std::io::{BufRead, BufReader};
    let mut lab = Lab::new();
    lab.stop();
    fs::write(lab.dir.join("state.json"), r#"{"confirmed":{"id":7,"config":{"routes":"legacy","owner":18446744073709551617099}},"pending":null,"last_id":7}"#).unwrap();
    lab.start();
    let rpc = |message: Value| {
        let mut sock = UnixStream::connect(lab.dir.join("control.sock")).unwrap();
        writeln!(sock, "{message}").unwrap();
        let mut line = String::new();
        BufReader::new(sock).read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()
    };
    let baseline = rpc(json!("edit_routes"));
    assert_eq!(baseline["Ok"]["base"]["version"], 7, "{baseline}");
    assert_eq!(baseline["Ok"]["routes"], json!([]));
    lab.commit("20s");
    lab.ok(&["confirm", "8"]);
    let refused = rpc(json!({"commit_routes":{"draft":baseline["Ok"],"seconds":20}}));
    assert!(
        refused["Err"].as_str().unwrap().contains("stale"),
        "{refused}"
    );
    assert_eq!(lab.ok(&["status"])["confirmed_version"], 8);
}

/// 命令经过实际二进制及 Unix socket。只编辑或脚本报错都不应触发提交。
#[test]
fn shell_edits_private_normalized_routes_and_stops_on_script_errors() {
    let lab = Lab::new();
    let shell = |lines: &str| {
        use std::process::Stdio;
        let mut child = lab
            .cmd()
            .arg("shell")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(lines.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let addresses = shell(
        "configure\nset interfaces wan0 address 2001:0db8::9/64\ncompare\ndelete interfaces wan0 address 2001:db8::9/64\ncompare\nexit\n",
    );
    assert!(
        addresses.status.success(),
        "{}",
        String::from_utf8_lossy(&addresses.stderr)
    );
    let output = String::from_utf8(addresses.stdout).unwrap();
    assert!(
        output.contains("+ set interfaces wan0 address 2001:db8::9/64")
            && output.contains("没有未提交的变更")
    );
    assert!(
        !shell("configure\nset ha virtual-address 198.18.0.1/32 dev wan0\n")
            .status
            .success()
    );
    let out = shell(
        "configure\nset routing static 2001:0db8:9::/64 metric 0 via fe80::1 dev wan0\nset routing static 2001:db8:9::/64 metric 5 dev wan1\ncompare\ndelete routing static 2001:0db8:9::/64 metric 0\ncompare\ndiscard\ncompare\n",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let diff = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        diff.matches("+ set routing static 2001:db8:9::/64 metric 1024 via fe80::1 dev wan0")
            .count(),
        1
    );
    assert_eq!(
        diff.matches("+ set routing static 2001:db8:9::/64 metric 5 dev wan1")
            .count(),
        2
    );
    assert!(diff.contains("没有未提交的变更"));
    let interface_help = shell("show ?\nconfigure\nrun show ?\n");
    assert!(interface_help.status.success());
    let usage = String::from_utf8(interface_help.stdout).unwrap();
    assert!(usage.lines().any(|s| s == "show interfaces [NAME]"));
    assert!(usage.lines().any(|s| s == "run show interfaces [NAME]"));
    let help = shell("configure\nset\trouting\tstatic 2001:db8::/64 ?\n");
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("metric N"));
    let abbreviated = shell("configu\t\n");
    assert!(!abbreviated.status.success());
    assert!(!String::from_utf8_lossy(&abbreviated.stdout).contains("router>"));
    let bad = shell(
        "configure\nset routing static 192.0.2.1/24 metric 1 dev wan0\ncommit --confirm-within 10s\n",
    );
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("invalid network"));
    assert_eq!(lab.ok(&["status"])["current_version"], 0);
}

/// 真实的 Tab 键必须经过终端行编辑器；管道输入另由脚本用例覆盖。
#[test]
#[ignore = "requires python3 and a Unix pseudo-terminal"]
fn shell_tab_completes_commands_in_terminal() {
    let lab = Lab::new();
    let status = Command::new("python3")
        .args([
            "-B",
            "tests/cli/completion.py",
            env!("CARGO_BIN_EXE_routeros"),
        ])
        .arg(&lab.dir)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(lab.ok(&["status"])["current_version"], 0);
}

#[test]
fn ospf_model_rejects_unbound_backend_before_commit() {
    let lab = Lab::new();
    let path = lab.dir.join("ospf.json");
    fs::write(&path, r#"{"protocols":{"format":1,"nodes":{"local":{"ospf":{"router_id":"192.0.2.1","interfaces":[]}}}}}"#).unwrap();
    let result = lab.run(&[
        "commit",
        "--file",
        path.to_str().unwrap(),
        "--confirm-within",
        "30s",
    ]);
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("OSPF"),
        "{result:?}"
    );
    assert!(lab.ok(&["status"])["pending_id"].is_null());
}

#[test]
fn ospf_transaction_binding_error_is_reported_before_allocating_version() {
    let lab = Lab::new();
    let file = lab.dir.join("unbound.json");
    fs::write(
        &file,
        r#"{"protocols":{"format":1,"nodes":{"local":{"ospfv3":{}}}}}"#,
    )
    .unwrap();
    let out = lab.run(&[
        "commit",
        "--file",
        file.to_str().unwrap(),
        "--confirm-within",
        "5s",
    ]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("OSPF backend not bound"));
    assert!(lab.ok(&["status"])["pending_id"].is_null());
}

#[test]
fn ospf_shell_compares_without_changing_running_version() {
    use std::process::Stdio;
    let lab = Lab::new();
    let mut child = lab
        .cmd()
        .arg("shell")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"configure\nset protocols ospf router-id 192.0.2.1\nset protocols ospf area 0.0.0.0 interface lan0 passive\ncompare\ndiscard\nexit\nexit\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("+ set protocols ospf area 0.0.0.0 interface lan0 passive")
    );
    assert_eq!(lab.ok(&["status"])["confirmed_version"], 0);
}

#[test]
fn ebgp_model_file_refusal_preserves_baseline() {
    let lab = Lab::new();
    let file = lab.dir.join("bgp.json");
    fs::write(&file,r#"{"protocols":{"format":1,"nodes":{"local":{"bgp":{"local_as":65010,"router_id":"192.0.2.1","neighbors":[]}}}}}"#).unwrap();
    let out = lab.run(&[
        "commit",
        "--file",
        file.to_str().unwrap(),
        "--confirm-within",
        "5s",
    ]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("BGP"),
        "{out:?}"
    );
    assert_eq!(lab.ok(&["status"])["confirmed_version"], 0);
}

#[test]
fn ebgp_shell_compares_prefixes_and_preserves_version() {
    use std::process::Stdio;
    let lab = Lab::new();
    let mut child = lab
        .cmd()
        .arg("shell")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"configure\nset protocols bgp local-as 65010\nset protocols bgp neighbor fd81::2 remote-as 65021\nset protocols bgp neighbor fd81::2 import ::/0\nset protocols bgp neighbor fd81::2 export 2001:db8::/32\ndelete protocols bgp neighbor fd81::2 import ::/0\ncompare\ndiscard\nexit\nexit\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let diff = String::from_utf8_lossy(&output.stdout);
    assert!(diff.contains("+ set protocols bgp neighbor fd81::2 export 2001:db8::/32"));
    assert!(!diff.contains("import"));
    assert_eq!(lab.ok(&["status"])["confirmed_version"], 0);
}

#[test]
fn wan_model_invalid_file_does_not_start_transaction() {
    let lab = Lab::new();
    let file = lab.dir.join("input.json");
    fs::write(&file, r#"{"wan":{"format":9,"mode":"balance"}}"#).unwrap();
    let out = lab.run(&[
        "commit",
        "--file",
        file.to_str().unwrap(),
        "--confirm-within",
        "10s",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("WAN"));
    assert_eq!(lab.ok(&["status"])["confirmed_version"], 0);
}

#[test]
fn wan_cli_empty_status_and_clear_draft() {
    let lab = Lab::new();
    assert_eq!(lab.ok(&["wan", "show"])["enabled"], false);
    use std::process::Stdio;
    let mut child = lab
        .cmd()
        .arg("shell")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            b"configure\nset wan mode balance\nset wan preferred A\ncompare\ndiscard\nexit\nexit\n",
        )
        .unwrap();
    let view = child.wait_with_output().unwrap();
    assert!(view.status.success());
    assert!(String::from_utf8_lossy(&view.stdout).contains("set wan preferred A"));
}
