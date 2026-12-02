"""在新建的网络命名空间内运行真实 FRR、Rust 服务和独立观察端。"""
import contextlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
    raise RuntimeError("isolated network namespace required")


def run(*args, check=True, **kwargs):
    result = subprocess.run(args, text=True, capture_output=True, timeout=12, **kwargs)
    if check and result.returncode:
        raise RuntimeError(f"{args}: {result.stderr} {result.stdout}")
    return result


def wait(condition, seconds=12):
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() >= end:
            raise TimeoutError(condition.__name__)
        time.sleep(0.05)


def stop(child):
    if child.poll() is None:
        child.kill()
    child.wait(timeout=5)


class Router:
    """每台路由器显式绑定自己的 FRR 守护进程目录。"""

    def __init__(self, root, name, stack, namespace=None):
        self.root = root / name
        self.root.mkdir()
        self.ns = namespace or f"ospf{os.getpid()}{name}"
        if namespace is None:
            run("ip", "netns", "add", self.ns)
            stack.callback(run, "ip", "netns", "del", self.ns)
        self.ip("link", "set", "lo", "up")
        self.stack = stack
        self.processes = {}
        self.frr = self.root / "frr"
        self.frr.mkdir()
        shutil.chown(self.frr, user="frr", group="frr")
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.env = dict(os.environ, ROUTEROS_FRR_DIR=str(self.frr))

    def ip(self, *args):
        return run("ip", "-n", self.ns, *args)

    def spawn(self, key, *args):
        p = subprocess.Popen(["ip", "netns", "exec", self.ns, *args], env=self.env)
        self.processes[key] = p
        self.stack.callback(stop, p)

    def daemon(self, name):
        self.spawn(
            name,
            f"/usr/lib/frr/{name}",
            "-f",
            "/dev/null",
            "--vty_socket",
            self.frr,
            "-z",
            self.frr / "zserv.api",
            "-i",
            self.frr / (name + ".pid"),
            "-A",
            "127.0.0.1",
        )

        def ready():
            assert self.processes[name].poll() is None
            return self.vty(name, "show version", check=False).returncode == 0

        wait(ready)

    def vty(self, name, *commands, check=True):
        args = [arg for cmd in commands for arg in ("-c", cmd)]
        return run("vtysh", "--vty_socket", self.frr, "-d", name, *args, check=check)

    def serve(self):
        self.spawn("routeros", CLI, "--state-dir", self.state, "serve")
        wait(lambda: self.cli("status", check=False).returncode == 0)

    def start(self):
        for name in ("zebra", "ospfd", "ospf6d"):
            self.daemon(name)
        self.serve()

    def cli(self, *args, check=True, **kwargs):
        return run(CLI, "--state-dir", self.state, *args, check=check, **kwargs)

    def commit(self, config, seconds=20, check=True):
        path = self.root / "input.json"
        path.write_text(json.dumps(config))
        return self.cli(
            "commit", "--file", path, "--confirm-within", f"{seconds}s", check=check
        )

    def running(self, name):
        return self.vty(name, "show running-config").stdout


def config(router_id, devs):
    i = {
        "router_id": router_id,
        "interfaces": [
            {"dev": d, "area": "0.0.0.0", "passive": passive} for d, passive in devs
        ],
    }
    return {"protocols": {"format": 1, "nodes": {"local": {"ospf": i, "ospfv3": i}}}}


def transaction(root, stack):
    r = Router(root, "a", stack)
    r.ip("link", "add", "lan0", "type", "dummy")
    r.ip("link", "set", "lan0", "up")
    r.ip("addr", "add", "192.0.2.1/24", "dev", "lan0")
    r.ip("addr", "add", "fd42:1::1/64", "dev", "lan0")
    r.start()
    c = config("192.0.2.1", [("lan0", True)])
    r.commit(c, 2)
    for name in ("ospfd", "ospf6d"):
        assert "router-id 192.0.2.1" in r.running(name)
    stop(r.processes["routeros"])
    r.serve()
    wait(lambda: json.loads(r.cli("status").stdout)["pending_id"] is None)
    for name in ("ospfd", "ospf6d"):
        assert "router-id" not in r.running(name)
    commands = ["configure"]
    for proto in ("ospf", "ospfv3"):
        commands.extend(
            [
                f"set protocols {proto} router-id 192.0.2.1",
                f"set protocols {proto} area 0.0.0.0 interface lan0 passive",
            ]
        )
    r.cli(
        "shell",
        input="\n".join(
            commands + ["compare", "commit --confirm-within 20s", "exit", "exit", ""]
        ),
    )
    version = json.loads(r.cli("status").stdout)["pending_id"]
    for proto in ("ospf", "ospfv3"):
        view = json.loads(r.cli("protocols", "show", proto).stdout)
        assert (
            view["configured"]["router_id"] == "192.0.2.1"
            and "neighbor" in view
            and "route" in view
        )
    r.cli("confirm", str(version))
    stop(r.processes["ospfd"])
    r.daemon("ospfd")
    wait(lambda: "router-id 192.0.2.1" in r.running("ospfd"))
    assert "ipv6 ospf6 passive" in r.running("ospf6d")
    # 外部原地改写不能被识别为守护进程换代，也不能被新提交覆盖。
    r.vty(
        "ospfd", "configure terminal", "router ospf", "ospf router-id 192.0.2.77", "end"
    )
    assert r.commit(c, check=False).returncode
    assert r.cli("route", "reconcile", check=False).returncode
    assert "ospfd" in json.loads(r.cli("status").stdout)["ospf_error"]
    assert "router-id 192.0.2.77" in r.running("ospfd")


def partial_failure(root, stack):
    """从持久回执选择故障点，验证第二协议离线和管理进程中断两条补偿路径。"""
    r = Router(root, "a", stack)
    devices = []
    addresses = []
    for n in range(12):
        dev = f"svc{n}"
        r.ip("link", "add", dev, "type", "dummy")
        r.ip("link", "set", dev, "up")
        devices.append((dev, True))
        addresses.append({"dev": dev, "cidr": f"10.67.{n}.1/24"})
    r.start()
    c = config("192.0.2.1", devices)
    c["protocols"]["nodes"]["local"]["ospfv3"]["interfaces"] = []
    c["interface_addresses"] = {
        "format": 1,
        "nodes": {"local": addresses},
        "virtual": [],
    }
    path = r.root / "mixed.json"
    path.write_text(json.dumps(c))
    for terminate_manager in (False, True):
        child = subprocess.Popen(
            [
                CLI,
                "--state-dir",
                r.state,
                "commit",
                "--file",
                path,
                "--confirm-within",
                "30s",
            ],
            stderr=subprocess.PIPE,
        )
        stack.callback(stop, child)
        end = time.monotonic() + 12
        while True:
            current = r.state / "state.json"
            records = (
                json.loads(current.read_text()).get("routes")
                if current.exists()
                else None
            )
            journal = ((records or {}).get("ospf") or {}).get("journal")
            if journal and journal["progress"]["ospf"]["cursor"] >= 2:
                assert journal["progress"]["ospfv3"]["cursor"] == 0
                break
            assert child.poll() is None, child.stderr.read()
            assert time.monotonic() < end
            time.sleep(0.001)
        stop(r.processes["routeros" if terminate_manager else "ospf6d"])
        _, error = child.communicate(timeout=15)
        assert child.returncode, error
        if terminate_manager:
            r.serve()
        else:
            assert b"rollback complete:" in error, error
            assert "router-id" not in r.running("ospfd")
            # 如果第二个守护进程在发送之后、回读之前退出，这一项应等待回读，IPv4 已独立恢复。
            partial = json.loads(r.cli("status").stdout)
            if partial["pending_id"] is not None:
                assert partial["route_phase"] == "conflict", partial
            r.daemon("ospf6d")
            r.cli("route", "reconcile")
        assert json.loads(r.cli("status").stdout)["pending_id"] is None
        assert "router-id" not in r.running("ospfd")
        assert "router-id" not in r.running("ospf6d")
        assert all(
            a["cidr"].split("/")[0]
            not in r.ip("-4", "addr", "show", "dev", a["dev"]).stdout
            for a in addresses
        )

    # 另一个命名空间的真实 FRR 也不得接收本节点候选。
    foreign = Router(root, "foreign", stack)
    foreign.daemon("zebra")
    foreign.daemon("ospfd")
    stop(r.processes["routeros"])
    r.env["ROUTEROS_FRR_DIR"] = str(foreign.frr)
    r.serve()
    c = config("192.0.2.88", [])
    del c["protocols"]["nodes"]["local"]["ospfv3"]
    assert r.commit(c, check=False).returncode
    assert "router-id" not in foreign.running("ospfd")


def forwarding(root, stack):
    """两个业务端只有本侧网关；从两个方向独立检查邻居、内核前缀和数据包。"""
    a, b = (Router(root, name, stack) for name in ("a", "b"))

    def pair(left, ldev, right, rdev):
        run(
            "ip", "link", "add", "leftport", "type", "veth", "peer", "name", "rightport"
        )
        for dev, ns, name in [("leftport", left, ldev), ("rightport", right, rdev)]:
            run("ip", "link", "set", dev, "netns", ns)
            run("ip", "-n", ns, "link", "set", dev, "name", name)
            run("ip", "-n", ns, "link", "set", name, "up")

    pair(a.ns, "transit0", b.ns, "transit0")
    clients = []
    for n, r in enumerate((a, b), 1):
        ns = r.ns + "c"
        clients.append(ns)
        run("ip", "netns", "add", ns)
        stack.callback(run, "ip", "netns", "del", ns)
        pair(r.ns, "lan0", ns, "lan0")
        # 独立挂载的 proc 让转发开关只作用于本轮路由器的网络命名空间。
        run(
            "ip",
            "netns",
            "exec",
            r.ns,
            "sh",
            "-ec",
            "mount -t proc proc /proc; echo 1 > /proc/sys/net/ipv4/ip_forward; "
            "echo 1 > /proc/sys/net/ipv6/conf/all/forwarding",
        )
        for family, transit, router, client, mask in [
            ("-4", f"10.200.0.{n}", "10.201.%d.1" % n, "10.201.%d.2" % n, 24),
            ("-6", f"fd42:200::{n}", f"fd42:201:{n}::1", f"fd42:201:{n}::2", 64),
        ]:
            r.ip(family, "addr", "add", f"{transit}/{mask}", "dev", "transit0")
            r.ip(family, "addr", "add", f"{router}/{mask}", "dev", "lan0")
            run(
                "ip", "-n", ns, family, "addr", "add", f"{client}/{mask}", "dev", "lan0"
            )
            run(
                "ip",
                "-n",
                ns,
                family,
                "route",
                "add",
                "default",
                "via",
                router,
                "dev",
                "lan0",
            )
        r.start()
        version = r.vty("ospfd", "show version").stdout.splitlines()[0]
        assert "8.4.4" in version, version
        initial = {f: json.loads(r.ip(f, "-j", "route").stdout) for f in ("-4", "-6")}
        assert all(
            row.get("protocol") != "ospf" for rows in initial.values() for row in rows
        )
        for engine in ("ospfd", "ospf6d"):
            assert "router-id" not in r.running(engine)
        print(r.ns, version, "initial routes", json.dumps(initial), flush=True)
        r.ip("route", "add", "blackhole", "198.18.71.0/24", "metric", "71")
    for n, r in enumerate((a, b), 1):
        # 等待链路本地地址完成 DAD，避免把尚未就绪的接口作为有效输入。
        def link_ready(dev):
            rows = json.loads(r.ip("-j", "-6", "addr", "show", "dev", dev).stdout)[0][
                "addr_info"
            ]
            return any(
                x.get("scope") == "link" and not x.get("tentative") for x in rows
            )

        wait(lambda: all(link_ready(dev) for dev in ("transit0", "lan0")))
        v = json.loads(
            r.commit(
                config(f"192.0.2.{n}", [("transit0", False), ("lan0", True)]), 30
            ).stdout
        )["pending_id"]
        r.cli("confirm", str(v))

    def dest(n, proto):
        return f"10.201.{3-n}.2" if proto == "ospf" else f"fd42:201:{3-n}::2"

    def prefix(n, proto):
        return f"10.201.{3-n}.0/24" if proto == "ospf" else f"fd42:201:{3-n}::/64"

    def learned(n, r, proto):
        p = prefix(n, proto)
        family = "-4" if proto == "ospf" else "-6"
        return any(
            row.get("protocol") == "ospf"
            for row in json.loads(
                r.ip(family, "-j", "route", "show", "exact", p).stdout
            )
        )

    def converged():
        return all(
            learned(n, r, p)
            for n, r in enumerate((a, b), 1)
            for p in ("ospf", "ospfv3")
        )

    try:
        wait(converged, 95)
    except TimeoutError:
        for r in (a, b):
            for family, name in [("-4", "ospfd"), ("-6", "ospf6d")]:
                print(
                    r.ip(family, "route").stdout,
                    r.running(name),
                    r.vty(
                        name,
                        "show ip ospf neighbor"
                        if name == "ospfd"
                        else "show ipv6 ospf6 neighbor",
                    ).stdout,
                    flush=True,
                )
        raise
    for n, r in enumerate((a, b), 1):
        for proto in ("ospf", "ospfv3"):
            target = dest(n, proto)
            view = json.loads(r.cli("protocols", "show", proto, target).stdout)
            neighbors = json.dumps(view["neighbor"]).lower()
            assert "full" in neighbors and "lan0" not in neighbors, view
            assert prefix(n, proto) in json.dumps(view["route"]), view["route"]
            assert view["kernel"][0]["dev"] == "transit0"
            run(
                "ip",
                "netns",
                "exec",
                clients[n - 1],
                "ping",
                "-c",
                "2",
                "-W",
                "1",
                target,
            )
    # 临时撤下 B 的 IPv6 被动接口；IPv4、原有静态黑洞和已建邻接应保持。
    change = config("192.0.2.2", [("transit0", False)])
    del change["protocols"]["nodes"]["local"]["ospf"]
    b.commit(change, 15)
    wait(lambda: not learned(1, a, "ospfv3"))
    assert learned(1, a, "ospf")
    run(
        "ip", "netns", "exec", clients[0], "ping", "-c", "1", "-W", "1", dest(1, "ospf")
    )
    wait(lambda: learned(1, a, "ospfv3"), 35)
    run(
        "ip",
        "netns",
        "exec",
        clients[0],
        "ping",
        "-6",
        "-c",
        "1",
        "-W",
        "2",
        dest(1, "ospfv3"),
    )
    assert json.loads(b.cli("status").stdout)["pending_id"] is None
    for r in [a, b]:
        assert "blackhole" in r.ip("route", "show", "exact", "198.18.71.0/24").stdout


if __name__ == "__main__":
    CASE, CLI = sys.argv[1:]
    with contextlib.ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="ros-")))
        root.chmod(0o755)
        globals()[CASE](root, stack)
