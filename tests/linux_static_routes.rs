//! 每个用例通过 unshare 创建独占网络命名空间，失败时不会回退到宿主路由表。
#![cfg(target_os = "linux")]
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Child, Command, Output},
    thread,
    time::{Duration, Instant},
};

fn good(o: Output) -> String {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}
fn ip(args: &[&str]) -> String {
    good(Command::new("ip").args(args).output().unwrap())
}
/// 子进程必须处于不同的 netns，要求初始双栈主表为空（部分内核会自动创建隧道接口）。
fn isolated(name: &str) -> bool {
    let ns = fs::read_link("/proc/self/ns/net").unwrap();
    if let Some(parent) = std::env::var_os("ROUTEROS_TEST_PARENT_NS") {
        assert_ne!(ns, PathBuf::from(parent));
        let links: Vec<Value> = serde_json::from_str(&ip(&["-j", "link", "show"])).unwrap();
        assert!(links.iter().any(|l| l["ifname"] == "lo"));
        for fam in ["-4", "-6"] {
            assert!(ip(&[fam, "route", "show", "table", "main"]).is_empty());
        }
        return true;
    }
    let s = Command::new("unshare")
        .arg("--net")
        .arg(std::env::current_exe().unwrap())
        .args([name, "--exact", "--ignored", "--nocapture"])
        .env("ROUTEROS_TEST_PARENT_NS", ns)
        .status()
        .unwrap();
    assert!(
        s.success(),
        "isolated test failed (unshare requires a permitted Linux test host)"
    );
    false
}
struct Lab {
    dir: PathBuf,
    server: Option<Child>,
}
impl Lab {
    fn new() -> Self {
        ip(&["link", "set", "lo", "up"]);
        ip(&["link", "add", "wan0", "type", "dummy"]);
        ip(&["link", "set", "wan0", "up"]);
        ip(&["addr", "add", "192.0.2.5/24", "dev", "wan0"]);
        ip(&[
            "-6",
            "addr",
            "add",
            "2001:db8:1::5/64",
            "dev",
            "wan0",
            "nodad",
        ]);
        let dir = PathBuf::from(format!("/tmp/ros-net-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let mut lab = Self { dir, server: None };
        lab.start();
        lab
    }
    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_routeros"));
        c.arg("--state-dir").arg(&self.dir);
        c
    }
    fn start(&mut self) {
        self.server = Some(self.cmd().arg("serve").spawn().unwrap());
        self.wait(|| self.cmd().arg("status").output().unwrap().status.success())
    }
    fn stop(&mut self) {
        if let Some(mut c) = self.server.take() {
            let _ = c.kill();
            c.wait().unwrap();
        }
    }
    fn wait(&self, mut predicate: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(12);
        while !predicate() {
            assert!(Instant::now() < end, "timed out");
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn cli(&self, args: &[&str]) -> Value {
        serde_json::from_str(&good(self.cmd().args(args).output().unwrap())).unwrap()
    }
    fn commit_cmd(&self, config: Value, win: &str) -> Command {
        let path = self.dir.join("cfg.json");
        fs::write(&path, config.to_string()).unwrap();
        let mut c = self.cmd();
        c.args(["commit", "--file"])
            .arg(path)
            .args(["--confirm-within", win]);
        c
    }
    fn commit(&self, routes: Vec<Value>, win: &str) -> Output {
        self.commit_cmd(json!({"routes":routes}), win)
            .output()
            .unwrap()
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        self.stop();
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn route(dst: &str, via: Option<&str>) -> Value {
    let mut r = json!({"destination":dst,"metric":42,"dev":"wan0"});
    if let Some(v) = via {
        r["via"] = json!(v)
    }
    r
}
fn paths(fam: &str, dst: &str) -> String {
    ip(&[fam, "route", "show", "table", "main", "exact", dst])
}

#[test]
#[ignore = "requires iproute2, CAP_NET_ADMIN and private network namespaces"]
fn dual_stack_commit_conflict_and_expiry() {
    if !isolated("dual_stack_commit_conflict_and_expiry") {
        return;
    }
    let mut lab = Lab::new();
    let a = route("0.0.0.0/0", Some("192.0.2.1"));
    let b = route("::/0", Some("fe80::1"));
    let direct = route("198.51.100.0/24", None);
    ip(&["route", "add", "default", "dev", "wan0", "metric", "42"]);
    assert!(
        !lab.commit(vec![direct.clone(), a.clone()], "30s")
            .status
            .success()
    );
    assert!(paths("-4", "198.51.100.0/24").is_empty());
    assert!(paths("-4", "default").contains("wan0"));
    ip(&["route", "del", "default", "dev", "wan0", "metric", "42"]);
    ip(&["route", "add", "default", "dev", "wan0", "metric", "99"]);
    good(lab.commit(vec![direct, a, b], "30s"));
    lab.cli(&["confirm", "1"]);
    assert!(ip(&["route", "get", "203.0.113.1"]).contains("192.0.2.1"));
    assert!(ip(&["-6", "route", "get", "2001:db8:2::1"]).contains("fe80::1"));
    assert!(ip(&["route", "get", "198.51.100.9"]).contains("dev wan0"));
    lab.stop();
    lab.start();
    assert_eq!(
        lab.cli(&["route", "show"])
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| v["managed"] == true)
            .count(),
        3
    );
    good(
        lab.commit_cmd(json!({"site":"office"}), "20s")
            .output()
            .unwrap(),
    );
    lab.cli(&["confirm", "2"]);
    good(lab.commit(vec![], "2s"));
    assert!(paths("-6", "::/0").is_empty());
    assert!(paths("-4", "default").contains("metric 99"));
    lab.wait(|| {
        paths("-6", "::/0").contains("fe80::1") && paths("-4", "default").contains("metric 42")
    });
    assert!(paths("-4", "default").contains("metric 42"));
}
#[test]
#[ignore = "requires isolated Linux networking"]
fn partial_failure_and_external_drift() {
    if !isolated("partial_failure_and_external_drift") {
        return;
    }
    let lab = Lab::new();
    let dst = "198.51.100.0/24";
    let dst6 = "2001:db8:9::/64";
    let a = route(dst, None);
    assert!(
        !lab.commit(
            vec![a.clone(), route(dst6, Some("2001:db8:ffff::1"))],
            "20s"
        )
        .status
        .success()
    );
    assert!(paths("-4", dst).is_empty());
    assert!(lab.cli(&["status"])["pending_id"].is_null());
    good(lab.commit(vec![a, route(dst6, None)], "2s"));
    ip(&[
        "route",
        "replace",
        dst,
        "via",
        "192.0.2.9",
        "dev",
        "wan0",
        "metric",
        "42",
        "proto",
        "static",
    ]);
    lab.wait(|| lab.cli(&["status"])["route_phase"] == "conflict");
    assert!(paths("-4", dst).contains("192.0.2.9"));
    assert!(paths("-6", dst6).is_empty());
    assert!(!lab.commit(vec![], "20s").status.success());
    ip(&["route", "del", dst, "metric", "42"]);
    lab.cli(&["route", "reconcile"]);
    assert!(lab.cli(&["status"])["pending_id"].is_null());
}

#[test]
#[ignore = "requires isolated Linux networking"]
fn interruption_during_apply_and_rollback() {
    if !isolated("interruption_during_apply_and_rollback") {
        return;
    }
    let mut lab = Lab::new();
    let routes = (1..=40)
        .map(|n| route(&format!("198.18.{n}.0/24"), None))
        .collect::<Vec<_>>();
    let snap = || -> Value {
        serde_json::from_slice(&fs::read(lab.dir.join("state.json")).unwrap()).unwrap()
    };
    let mut applying = lab
        .commit_cmd(json!({"routes":routes}), "60s")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    lab.wait(|| snap()["routes"]["journal"]["changes"][0]["step"] == "applied");
    lab.stop();
    let _ = applying.wait().unwrap();
    lab.start();
    let st = lab.cli(&["status"]);
    if st["route_phase"] == "conflict" {
        // 回执未持久化的新增条目需要管理员核对。测试命名空间由本用例独占。
        for c in st["route_conflicts"].as_array().unwrap() {
            let dst = c["destination"].as_str().unwrap();
            if !paths("-4", dst).is_empty() {
                ip(&["route", "del", dst, "dev", "wan0", "metric", "42"]);
            }
        }
        lab.cli(&["route", "reconcile"]);
    }
    assert!(ip(&["route", "show", "root", "198.18.0.0/16"]).is_empty());
    good(lab.commit(routes, "4s"));
    let dir = lab.dir.clone();
    lab.wait(|| {
        let s: Value = serde_json::from_slice(&fs::read(dir.join("state.json")).unwrap()).unwrap();
        s["routes"]["journal"]["phase"] == "rolling_back"
    });
    lab.stop();
    lab.start();
    lab.stop();
    lab.start();
    assert!(lab.cli(&["status"])["pending_id"].is_null());
    assert!(ip(&["route", "show", "root", "198.18.0.0/16"]).is_empty());
}

#[test]
#[ignore = "requires isolated Linux networking"]
fn multipath_inventory_writer_exclusion_and_update() {
    if !isolated("multipath_inventory_writer_exclusion_and_update") {
        return;
    }
    let lab = Lab::new();
    ip(&[
        "route",
        "add",
        "198.51.100.0/24",
        "table",
        "222",
        "proto",
        "222",
        "nexthop",
        "via",
        "192.0.2.1",
        "dev",
        "wan0",
        "nexthop",
        "via",
        "192.0.2.2",
        "dev",
        "wan0",
    ]);
    let list = lab.cli(&["route", "show"]);
    let item = list
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["route"]["dst"] == "198.51.100.0/24")
        .unwrap();
    assert_eq!(item["managed"], false);
    assert_eq!(item["route"]["nexthops"].as_array().unwrap().len(), 2);
    let dst = "203.0.113.0/24";
    good(lab.commit(vec![route(dst, Some("192.0.2.1"))], "20s"));
    lab.cli(&["confirm", "1"]);
    let mut other = Lab {
        dir: lab.dir.join("second"),
        server: None,
    };
    other.start();
    assert!(
        !other
            .commit(vec![route("10.10.0.0/16", None)], "20s")
            .status
            .success()
    );
    let update = good(lab.commit(vec![route(dst, Some("192.0.2.2"))], "20s"));
    let id = serde_json::from_str::<Value>(&update).unwrap()["pending_id"].to_string();
    lab.cli(&["confirm", &id]);
    assert!(paths("-4", dst).contains("192.0.2.2"));
    assert!(
        !lab.commit(vec![route(dst, Some("10.0.0.99"))], "20s")
            .status
            .success()
    );
    assert!(paths("-4", dst).contains("192.0.2.2"));
    assert!(lab.cli(&["status"])["pending_id"].is_null());
    let clear = good(lab.commit(vec![], "2s"));
    let pending = serde_json::from_str::<Value>(&clear).unwrap()["pending_id"].to_string();
    ip(&[
        "route",
        "add",
        dst,
        "via",
        "192.0.2.9",
        "dev",
        "wan0",
        "metric",
        "42",
    ]);
    assert!(
        !lab.cmd()
            .args(["confirm", &pending])
            .output()
            .unwrap()
            .status
            .success()
    );
    lab.wait(|| lab.cli(&["status"])["route_phase"] == "conflict");
    assert!(paths("-4", dst).contains("192.0.2.9"));
}

#[test]
#[ignore = "requires an isolated Linux network namespace and mount capability"]
fn bootstrap_verifies_owned_routes_in_node_namespace() {
    if !isolated("bootstrap_verifies_owned_routes_in_node_namespace") {
        return;
    }
    let mut node = Lab::new();
    let route = json!({"destination":"198.51.100.0/24","dev":"wan0","metric":100});
    good(node.commit(vec![route], "30s"));
    node.cli(&["confirm", "1"]);
    node.stop();
    let old = fs::read(node.dir.join("state.json")).unwrap();
    let ns = format!("ros-ha-bootstrap-{}", std::process::id());
    ip(&["netns", "attach", &ns, &std::process::id().to_string()]);
    struct Scope(String, PathBuf);
    impl Drop for Scope {
        fn drop(&mut self) {
            let _ = Command::new("ip").args(["netns", "del", &self.0]).status();
            let _ = fs::remove_dir_all(&self.1);
        }
    }
    let scope = Scope(
        ns,
        std::env::temp_dir().join(format!("ros-import-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&scope.1).unwrap();
    let arb = scope.1.join("arb");
    let other = scope.1.join("b");
    let file = scope.1.join("config.json");
    fs::write(&file,json!({"cluster":"lab","arbiter_dir":arb,"nodes":[{"id":"A","dir":node.dir,"netns":scope.0,"ports":["a-lan"]},{"id":"B","dir":other,"ports":["b-lan"]}]}).to_string()).unwrap();
    let init = || {
        Command::new("unshare")
            .args(["--net", env!("CARGO_BIN_EXE_routeros"), "--state-dir"])
            .arg(&arb)
            .args(["ha", "init", "--config"])
            .arg(&file)
            .output()
            .unwrap()
    };
    ip(&[
        "route",
        "del",
        "198.51.100.0/24",
        "dev",
        "wan0",
        "metric",
        "100",
    ]);
    let rejected = init();
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("route conflict"),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );
    assert_eq!(fs::read(node.dir.join("state.json")).unwrap(), old);
    ip(&[
        "route",
        "add",
        "198.51.100.0/24",
        "dev",
        "wan0",
        "metric",
        "100",
        "proto",
        "static",
    ]);
    good(init());
    let replica = routeros::ha::replica::Replica::open(
        routeros::store::Store::open_existing(&other).unwrap(),
        "lab",
        "B",
        "A",
    )
    .unwrap();
    let image = routeros::ha::ConfigImage::decode(replica.image(replica.base()).unwrap()).unwrap();
    assert_eq!(image.managed.len(), 1);
    assert_eq!(image.managed[0].destination, "198.51.100.0/24");
}

/// 两个真实终端在同一版本上编辑。核对内核、未知 JSON 以及无人确认时的自动恢复。
#[test]
#[ignore = "requires an isolated Linux network namespace"]
fn interactive_sessions_preserve_unrelated_config_and_rollback() {
    if !isolated("interactive_sessions_preserve_unrelated_config_and_rollback") {
        return;
    }
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };

    let lab = Lab::new();
    let seed = lab.dir.join("seed.json");
    fs::write(&seed, r#"{"customer":{"number":18446744073709551617099}}"#).unwrap();
    lab.cli(&[
        "commit",
        "--file",
        seed.to_str().unwrap(),
        "--confirm-within",
        "20s",
    ]);
    lab.cli(&["confirm", "1"]);
    let shell = || {
        lab.cmd()
            .arg("shell")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let script = |input: &str| {
        let mut child = shell();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let v4 = "198.51.100.0/24";
    let v6 = "2001:db8:9::/64";
    // compare 的完整输出表明第二个会话已经取得版本 1，此后保持其 stdin 打开。
    let mut other = shell();
    writeln!(
        other.stdin.as_mut().unwrap(),
        "configure\nset routing static {v4} metric 99 dev wan0\ncompare"
    )
    .unwrap();
    let mut line = String::new();
    BufReader::new(other.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.contains("metric 99"), "{line}");
    assert!(ip(&["-4", "route", "show", "exact", v4]).is_empty());

    let change = format!(
        "configure\nset routing static {v4} metric 42 via 192.0.2.1 dev wan0\nset routing static {v6} metric 42 dev wan0\ncompare\ncommit --confirm-within 20s\n"
    );
    let applied = good(script(&change));
    assert!(
        applied.contains("待确认版本 2") && !applied.contains("metric 99"),
        "{applied}"
    );
    good(script("confirm 2\n"));
    assert!(ip(&["-4", "route", "show", "exact", v4]).contains("via 192.0.2.1"));
    assert!(ip(&["-6", "route", "show", "exact", v6]).contains("metric 42"));
    other
        .stdin
        .take()
        .unwrap()
        .write_all(b"commit --confirm-within 20s\n")
        .unwrap();
    let rejected = other.wait_with_output().unwrap();
    assert!(
        !rejected.status.success()
            && String::from_utf8_lossy(&rejected.stderr).contains("stale edit baseline")
    );
    assert!(
        fs::read_to_string(lab.dir.join("state.json"))
            .unwrap()
            .contains("18446744073709551617099")
    );

    let delete =
        format!("configure\ndelete routing static {v4} metric 42\ncommit --confirm-within 2s\n");
    assert!(good(script(&delete)).contains("待确认版本 3"));
    assert!(ip(&["-4", "route", "show", "exact", v4]).is_empty());
    assert!(ip(&["-6", "route", "show", "exact", v6]).contains("metric 42"));
    lab.wait(|| ip(&["-4", "route", "show", "exact", v4]).contains("via 192.0.2.1"));
    assert_eq!(lab.cli(&["status"])["confirmed_version"], 2);
}

/// 直接与独立 iproute2 查询核对接口属性。运营状态与管理员启用标志各自保留。
#[test]
#[ignore = "requires iproute2, CAP_NET_ADMIN and private network namespaces"]
fn interface_inventory_tracks_local_links_and_addresses() {
    if !isolated("interface_inventory_tracks_local_links_and_addresses") {
        return;
    }
    use std::{io::Write, process::Stdio};
    let lab = Lab::new();
    ip(&["link", "add", "unused0", "type", "dummy"]);
    ip(&[
        "link", "add", "carrier0", "type", "veth", "peer", "name", "peer0",
    ]);
    ip(&["link", "set", "carrier0", "up"]);
    let before = lab.cli(&["status"]);
    let list = lab.cli(&["interface", "show"]);
    let links = list.as_array().unwrap();
    let unused = links.iter().find(|r| r["ifname"] == "unused0").unwrap();
    assert_eq!(unused["addr_info"], json!([]));
    assert!(!unused["flags"].as_array().unwrap().contains(&json!("UP")));
    let carrier = links.iter().find(|r| r["ifname"] == "carrier0").unwrap();
    assert!(carrier["flags"].as_array().unwrap().contains(&json!("UP")));
    assert!(
        !carrier["flags"]
            .as_array()
            .unwrap()
            .contains(&json!("LOWER_UP"))
    );
    let link: Value =
        serde_json::from_str(&ip(&["-j", "link", "show", "dev", "carrier0"])).unwrap();
    assert_eq!(carrier["operstate"], link[0]["operstate"]);
    ip(&["link", "set", "peer0", "up"]);
    lab.wait(|| lab.cli(&["interface", "show", "carrier0"])[0]["operstate"] == "UP");
    let wan = links.iter().find(|r| r["ifname"] == "wan0").unwrap();
    let expected: Value =
        serde_json::from_str(&ip(&["-j", "address", "show", "dev", "wan0"])).unwrap();
    for key in ["ifindex", "ifname", "mtu", "address", "flags", "operstate"] {
        assert_eq!(wan[key], expected[0][key], "{key}");
    }
    for (family, local, prefix) in [("inet", "192.0.2.5", 24), ("inet6", "2001:db8:1::5", 64)] {
        assert!(
            wan["addr_info"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["family"] == family && a["local"] == local && a["prefixlen"] == prefix)
        );
    }

    // 在打开草稿的同时查询正在生效的地址，内核地址变动应立即可见。
    ip(&["addr", "add", "192.0.2.99/32", "dev", "wan0"]);
    let mut shell = lab
        .cmd()
        .arg("shell")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    shell
        .stdin
        .take()
        .unwrap()
        .write_all(b"configure\nrun show interfaces wan0\n")
        .unwrap();
    let current: Value = serde_json::from_str(&good(shell.wait_with_output().unwrap())).unwrap();
    assert_eq!(current.as_array().unwrap().len(), 1);
    assert_eq!(current[0]["ifname"], "wan0");
    assert!(
        current[0]["addr_info"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["local"] == "192.0.2.99")
    );
    assert!(
        !lab.cmd()
            .args(["interface", "show", "absent0"])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(lab.cli(&["status"]), before);
}

#[test]
#[ignore = "requires an isolated Linux network namespace"]
fn address_plan_checks_live_ownership_without_writing() {
    if !isolated("address_plan_checks_live_ownership_without_writing") {
        return;
    }
    let lab = Lab::new();
    let file = lab.dir.join("addresses.json");
    let check = |cidr: &str, dev: &str| {
        fs::write(&file,json!({"interface_addresses":{"format":1,"nodes":{"local":[{"dev":dev,"cidr":cidr}]},"virtual":[]}}).to_string()).unwrap();
        lab.cmd()
            .args(["interface", "address", "check", "--file"])
            .arg(&file)
            .output()
            .unwrap()
    };
    let result: Value = serde_json::from_str(&good(check("2001:0db8:8::10/64", "wan0"))).unwrap();
    assert_eq!(result["node"], "local");
    assert_eq!(result["node_addresses"][0]["cidr"], "2001:db8:8::10/64");
    assert!(!ip(&["-6", "addr", "show", "dev", "wan0"]).contains("2001:db8:8::10"));
    for (cidr, dev) in [
        ("192.0.2.5/32", "wan0"),
        ("192.0.2.66/24", "missing0"),
        ("192.0.2.11/33", "wan0"),
    ] {
        assert!(!check(cidr, dev).status.success(), "{cidr}");
    }
    assert_eq!(lab.cli(&["status"])["confirmed_version"], 0);
}

#[test]
#[ignore = "requires an isolated Linux network namespace"]
fn address_receipts_protect_secondary_and_unacknowledged_write() {
    use routeros::interfaces::{
        address::Address,
        recovery::{Records, Step},
    };
    if !isolated("address_receipts_protect_secondary_and_unacknowledged_write") {
        return;
    }
    let _lab = Lab::new();
    let address = Address {
        dev: "wan0".into(),
        cidr: "198.18.0.1/24".parse().unwrap(),
    };
    let mut j = Records::default().prepare(1, &[address], &[]).unwrap();
    j.run(true, false, |_| Ok(()), || Ok(())).unwrap().unwrap();
    j.verify().unwrap();
    ip(&["addr", "add", "198.18.0.2/24", "dev", "wan0"]);
    assert!(j.run(true, true, |_| Ok(()), || Ok(())).unwrap().is_err());
    assert!(ip(&["addr", "show", "dev", "wan0"]).contains("198.18.0.2/24"));
    ip(&["addr", "del", "198.18.0.2/24", "dev", "wan0"]);
    j.changes[0].step = Step::Writing;
    assert!(j.run(true, true, |_| Ok(()), || Ok(())).unwrap().is_err());
    assert!(ip(&["addr", "show", "dev", "wan0"]).contains("198.18.0.1/24"));
    j.changes[0].step = Step::Applied;
    j.run(true, true, |_| Ok(()), || Ok(())).unwrap().unwrap();
    assert!(!ip(&["addr", "show", "dev", "wan0"]).contains("198.18.0.1/24"));
}

fn address_config(cidrs: &[&str], routes: Vec<Value>) -> Value {
    let entries: Vec<_> = cidrs
        .iter()
        .map(|cidr| json!({"dev":"wan0","cidr":cidr}))
        .collect();
    json!({"interface_addresses":{"format":1,"nodes":{"local":entries},"virtual":[]},"routes":routes})
}
#[test]
#[ignore = "requires private Linux network namespaces"]
fn address_transaction_combines_route_and_dual_stack_deadline() {
    if !isolated("address_transaction_combines_route_and_dual_stack_deadline") {
        return;
    }
    let mut lab = Lab::new();
    let routes = vec![route("203.0.113.0/24", Some("198.18.0.254"))];
    let cfg = address_config(&["198.18.0.1/24", "2001:db8:abcd::1/64"], routes);
    good(lab.commit_cmd(cfg, "15s").output().unwrap());
    assert!(paths("-4", "203.0.113.0/24").contains("198.18.0.254"));
    assert!(!ip(&["-6", "addr", "show", "to", "2001:db8:abcd::1/128"]).contains("tentative"));
    lab.cli(&["confirm", "1"]);
    lab.stop();
    lab.start();
    good(
        lab.commit_cmd(address_config(&[], vec![]), "2s")
            .output()
            .unwrap(),
    );
    assert!(!ip(&["addr", "show", "dev", "wan0"]).contains("198.18.0.1/24"));
    lab.stop();
    lab.start();
    lab.wait(|| lab.cli(&["status"])["pending_id"].is_null());
    assert!(ip(&["addr", "show", "dev", "wan0"]).contains("198.18.0.1/24"));
    assert!(paths("-4", "203.0.113.0/24").contains("198.18.0.254"));
    assert_eq!(lab.cli(&["status"])["confirmed_version"], 1);
}

#[test]
#[ignore = "requires private Linux network namespaces"]
fn address_rollback_continues_after_external_change() {
    if !isolated("address_rollback_continues_after_external_change") {
        return;
    }
    let lab = Lab::new();
    good(
        lab.commit_cmd(
            address_config(&["198.18.0.7/24", "198.19.0.7/24"], vec![]),
            "2s",
        )
        .output()
        .unwrap(),
    );
    ip(&[
        "addr",
        "change",
        "198.19.0.7/24",
        "dev",
        "wan0",
        "valid_lft",
        "300",
        "preferred_lft",
        "100",
    ]);
    lab.wait(|| lab.cli(&["status"])["route_phase"] == "conflict");
    let actual = ip(&["addr", "show", "dev", "wan0"]);
    assert!(actual.contains("198.19.0.7/24"));
    assert!(!actual.contains("198.18.0.7/24"));
    assert_eq!(lab.cli(&["status"])["confirmed_version"], 0);
    ip(&["addr", "del", "198.19.0.7/24", "dev", "wan0"]);
    lab.cli(&["route", "reconcile"]);
    assert!(lab.cli(&["status"])["pending_id"].is_null());
}
#[test]
#[ignore = "requires private Linux network namespaces"]
fn address_duplicate_ipv6_never_becomes_pending() {
    if !isolated("address_duplicate_ipv6_never_becomes_pending") {
        return;
    }
    let lab = Lab::new();
    ip(&[
        "link", "add", "dad0", "type", "veth", "peer", "name", "dad1",
    ]);
    let ns = format!("dad-{}", std::process::id());
    ip(&["netns", "add", &ns]);
    ip(&["link", "set", "dad1", "netns", &ns]);
    ip(&["-n", &ns, "link", "set", "dad1", "up"]);
    ip(&[
        "-n",
        &ns,
        "addr",
        "add",
        "2001:db8:d::1/64",
        "dev",
        "dad1",
        "nodad",
    ]);
    ip(&["link", "set", "dad0", "up"]);
    let cfg = json!({"interface_addresses":{"format":1,"nodes":{"local":[{"dev":"dad0","cidr":"2001:db8:d::1/64"}]},"virtual":[]}});
    let result = lab.commit_cmd(cfg, "10s").output().unwrap();
    let observed = ip(&["addr", "show", "dev", "dad0"]);
    ip(&["netns", "del", &ns]);
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("DAD"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!observed.contains("2001:db8:d::1"));
    assert!(lab.cli(&["status"])["pending_id"].is_null());
}

#[test]
#[ignore = "requires private Linux network namespaces"]
fn address_shell_and_file_share_ownership() {
    use std::{io::Write, process::Stdio};
    if !isolated("address_shell_and_file_share_ownership") {
        return;
    }
    let mut lab = Lab::new();
    lab.stop();
    fs::write(lab.dir.join("state.json"),r#"{"confirmed":{"id":5,"config":{"routes":"旧版扩展字段","opaque":18446744073709551617891}},"last_id":5,"pending":null}"#).unwrap();
    lab.start();
    let mut child = lab
        .cmd()
        .arg("shell")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"configure\nset interfaces wan0 address 198.18.0.19/24\ncommit --confirm-within 15s\nconfirm 6\n").unwrap();
    good(child.wait_with_output().unwrap());
    let snap = fs::read_to_string(lab.dir.join("state.json")).unwrap();
    assert!(
        snap.contains("旧版扩展字段") && snap.contains("18446744073709551617891"),
        "{snap}"
    );
    assert!(ip(&["addr", "show", "dev", "wan0"]).contains("198.18.0.19/24"));
    good(
        lab.commit_cmd(json!({"site":"old"}), "15s")
            .output()
            .unwrap(),
    );
    lab.cli(&["confirm", "7"]);
    assert!(ip(&["addr", "show", "dev", "wan0"]).contains("198.18.0.19/24"));
    good(
        lab.commit_cmd(address_config(&[], vec![]), "15s")
            .output()
            .unwrap(),
    );
    lab.cli(&["confirm", "8"]);
    assert!(!ip(&["addr", "show", "dev", "wan0"]).contains("198.18.0.19/24"));
}

#[test]
#[ignore = "requires private Linux network namespaces"]
fn address_removal_preserves_independent_routes_and_rebuilt_interface() {
    if !isolated("address_removal_preserves_independent_routes_and_rebuilt_interface") {
        return;
    }
    let lab = Lab::new();
    ip(&["link", "add", "extra0", "type", "dummy"]);
    ip(&["link", "set", "extra0", "up"]);
    let cfg = json!({"interface_addresses":{"format":1,"nodes":{"local":[{"dev":"extra0","cidr":"198.19.0.1/24"}]},"virtual":[]}});
    good(lab.commit_cmd(cfg, "15s").output().unwrap());
    lab.cli(&["confirm", "1"]);
    ip(&[
        "route",
        "add",
        "203.0.113.0/24",
        "dev",
        "extra0",
        "proto",
        "kernel",
    ]);
    let clear = || {
        lab.commit_cmd(address_config(&[], vec![]), "15s")
            .output()
            .unwrap()
    };
    assert!(!clear().status.success());
    assert!(paths("-4", "203.0.113.0/24").contains("extra0"));
    ip(&["link", "del", "extra0"]);
    ip(&["link", "add", "extra0", "type", "dummy"]);
    ip(&["link", "set", "extra0", "up"]);
    ip(&["addr", "add", "198.19.0.1/24", "dev", "extra0"]);
    assert!(!clear().status.success());
    assert!(ip(&["addr", "show", "dev", "extra0"]).contains("198.19.0.1/24"));
}

#[test]
#[ignore = "requires private Linux network namespaces"]
fn address_clear_multiple_primaries_and_secondary() {
    if !isolated("address_clear_multiple_primaries_and_secondary") {
        return;
    }
    let lab = Lab::new();
    ip(&["link", "add", "extra0", "type", "dummy"]);
    ip(&["link", "set", "extra0", "up"]);
    let entries: Vec<_> = ["198.18.0.1/24", "198.18.0.2/24", "198.19.0.1/24"]
        .iter()
        .map(|c| json!({"dev":"extra0","cidr":c}))
        .collect();
    let cfg = json!({"interface_addresses":{"format":1,"nodes":{"local":entries},"virtual":[]}});
    good(lab.commit_cmd(cfg, "15s").output().unwrap());
    lab.cli(&["confirm", "1"]);
    good(
        lab.commit_cmd(address_config(&[], vec![]), "15s")
            .output()
            .unwrap(),
    );
    lab.cli(&["confirm", "2"]);
    assert!(ip(&["-4", "-o", "addr", "show", "dev", "extra0"]).is_empty());
}

#[test]
#[ignore = "requires private Linux network namespaces"]
fn address_confirm_verifies_connected_route() {
    if !isolated("address_confirm_verifies_connected_route") {
        return;
    }
    let lab = Lab::new();
    good(
        lab.commit_cmd(address_config(&["198.18.0.5/24"], vec![]), "15s")
            .output()
            .unwrap(),
    );
    ip(&["route", "del", "198.18.0.0/24", "dev", "wan0"]);
    assert!(
        !lab.cmd()
            .args(["confirm", "1"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(lab.cli(&["status"])["confirmed_version"], 0);
}

#[test]
#[ignore = "requires private Linux network namespaces"]
fn address_process_restart_undoes_interrupted_dad() {
    if !isolated("address_process_restart_undoes_interrupted_dad") {
        return;
    }
    use std::process::Stdio;
    let mut lab = Lab::new();
    // 对端保持 DOWN，让地址一直处于 tentative，直到收到回执后杀掉服务。
    ip(&[
        "link", "add", "dad0", "type", "veth", "peer", "name", "dad1",
    ]);
    ip(&["link", "set", "dad0", "up"]);
    let cfg = json!({"interface_addresses":{"format":1,"nodes":{"local":[{"dev":"dad0","cidr":"2001:db8:e::1/64"}]},"virtual":[]}});
    let mut client = lab
        .commit_cmd(cfg, "20s")
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    lab.wait(|| {
        fs::read(lab.dir.join("state.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .is_some_and(|s| s["routes"]["addresses"]["journal"]["changes"][0]["step"] == "Applied")
    });
    assert!(ip(&["addr", "show", "dev", "dad0"]).contains("tentative"));
    lab.stop();
    assert!(!client.wait().unwrap().success());
    lab.start();
    let status = lab.cli(&["status"]);
    assert!(
        status["pending_id"].is_null() && status["confirmed_version"] == 0,
        "{status}"
    );
    assert!(!ip(&["addr", "show", "dev", "dad0"]).contains("2001:db8:e::1"));
}
