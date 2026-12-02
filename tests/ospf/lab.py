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

CASE, CLI = sys.argv[1:]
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

    def __init__(self, root, name, stack):
        self.root = root / name
        self.root.mkdir()
        self.ns = f"ospf{os.getpid()}{name}"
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
    assert "router-id 192.0.2.77" in r.running("ospfd")


if __name__ == "__main__":
    with contextlib.ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="ros-")))
        root.chmod(0o755)
        globals()[CASE](root, stack)
