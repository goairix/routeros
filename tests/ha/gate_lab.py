"""双栈转发夹具。仅在 unshare 创建的独立外层网络中运行。"""
import contextlib
import json
import os
import pathlib
import selectors
import signal
import socket
import shutil
import subprocess
import sys
import tempfile
import time

CASE, CLI, TEST = sys.argv[1:]
if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
    raise RuntimeError("isolated test namespace required")


def run(*args, check=True):
    result = subprocess.run(args, capture_output=True, text=True, timeout=8)
    if check and result.returncode:
        raise RuntimeError(f"{args}: {result.stderr}")
    return result


class Lab:
    def __init__(self, stack, before_init=None):
        self.stack = stack
        self.root = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.names = {n: f"rg{os.getpid()}{n}" for n in "fabxy"}
        for ns in self.names.values():
            run("ip", "netns", "add", ns)
            stack.callback(run, "ip", "netns", "del", ns)
        if before_init:
            self.ip("b", "link", "add", "offset", "type", "dummy")
            self.ip("b", "link", "del", "offset")
        for net, endpoint in enumerate("xy", 1):
            bridge = f"br{net}"
            self.ip("f", "link", "add", bridge, "type", "bridge")
            self.ip("f", "link", "set", bridge, "up")
            for num, n in enumerate(("a", "b", endpoint), 1):
                port, dev = f"{n}{net}", f"eth{net}"
                self.ip(
                    "f",
                    "link",
                    "add",
                    port,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    dev,
                    "netns",
                    self.names[n],
                )
                self.ip("f", "link", "set", port, "master", bridge, "up")
                self.ip(n, "link", "set", dev, "address", self.mac(net, num), "up")
                host = 2 if n == endpoint else 1
                self.ip(n, "addr", "add", f"10.31.{net}.{host}/24", "dev", dev)
                self.ip(
                    n,
                    "-6",
                    "addr",
                    "add",
                    f"fd42:{net}::{host}/64",
                    "dev",
                    dev,
                    "nodad",
                )
                if n != endpoint:
                    self.neighbor(n, net, 2, 3)
            for fam, dst, gw in [
                ("-4", f"10.31.{3-net}.0/24", f"10.31.{net}.1"),
                ("-6", f"fd42:{3-net}::/64", f"fd42:{net}::1"),
            ]:
                self.ip(
                    endpoint, fam, "route", "add", dst, "via", gw, "dev", f"eth{net}"
                )
        proc = self.root / "proc"
        proc.mkdir()
        for node in "ab":
            # 每次 ip netns exec 创建独立挂载空间。显式挂载 proc 以设置该测试节点的转发开关。
            run(
                "ip",
                "netns",
                "exec",
                self.names[node],
                "sh",
                "-ec",
                'mount -t proc proc "$1"; echo 1 > "$1/sys/net/ipv4/ip_forward"; echo 1 > "$1/sys/net/ipv6/conf/all/forwarding"',
                "sh",
                str(proc),
            )
        self.pin(1)
        self.arb = self.root / "arb"
        config = self.root / "config"
        config.write_text(
            json.dumps(
                {
                    "cluster": "lab",
                    "arbiter_dir": str(self.arb),
                    "fence_netns": self.names["f"],
                    "nodes": [
                        {
                            "id": n.upper(),
                            "dir": str(self.root / n),
                            "netns": self.names[n],
                            "ports": [n + "1", n + "2"],
                        }
                        for n in "ab"
                    ],
                }
            )
        )
        if before_init:
            before_init(self)
        self.cli("ha", "init", "--config", str(config))
        self.start()

    @staticmethod
    def mac(net, num):
        return f"02:00:00:31:0{net}:0{num}"

    def ip(self, n, *args):
        return run("ip", "-n", self.names[n], *args)

    def neighbor(self, n, net, host, mac):
        for family, ip in [
            ("-4", f"10.31.{net}.{host}"),
            ("-6", f"fd42:{net}::{host}"),
        ]:
            self.ip(
                n,
                family,
                "neigh",
                "replace",
                ip,
                "lladdr",
                self.mac(net, mac),
                "nud",
                "permanent",
                "dev",
                f"eth{net}",
            )

    def pin(self, router):
        self.neighbor("x", 1, 1, router)
        self.neighbor("y", 2, 1, router)

    def probes(self, expected):
        for fam, dst in [("-4", "10.31.2.2"), ("-6", "fd42:2::2")]:
            res = run(
                "ip",
                "netns",
                "exec",
                self.names["x"],
                "ping",
                fam,
                "-n",
                "-c",
                "1",
                "-W",
                "0.2",
                dst,
                check=False,
            )
            assert (res.returncode == 0) == expected and res.returncode in (0, 1), (
                fam,
                expected,
                res.stdout,
                res.stderr,
            )

    def cli(self, *args, check=True):
        return run(CLI, "--state-dir", str(self.arb), *args, check=check)

    def start(self, env=None):
        self.server = subprocess.Popen(
            [CLI, "--state-dir", str(self.arb), "ha", "arbiter"], env=env
        )
        self.stack.callback(self.stop, self.server)
        for _ in range(150):
            if self.server.poll() is not None:
                raise RuntimeError("arbiter exited")
            if self.cli("status", check=False).returncode == 0:
                return
            time.sleep(0.02)
        raise TimeoutError("arbiter status")

    @staticmethod
    def stop(p):
        if p.poll() is None:
            p.kill()
        p.wait(timeout=4)

    def status(self):
        return json.loads(self.cli("status").stdout)["role"]

    def promote(self, n, term):
        role = json.loads(self.cli("ha", "promote", "--node", n).stdout)["role"]
        assert (role["owner"], role["term"]) == (n, term)

    def worker(self, n, term, shim=None):
        command = [TEST, "--exact", CASE, "--ignored", "--nocapture"]
        if shim:
            command = [
                "unshare",
                "--mount",
                "--propagation",
                "private",
                "sh",
                "-ec",
                'mount --bind "$1" "$2"; shift 2; exec "$@"',
                "sh",
                str(shim / "nft"),
                shutil.which("nft"),
                *command,
            ]
        p = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env={
                **os.environ,
                "TEST_PAUSE": str(shim or ""),
                "ROUTEROS_TEST_GATE_WORKER": self.names[n],
                "ROUTEROS_GATE_TERM": str(term),
            },
        )
        self.stack.callback(self.stop, p)
        return p

    @staticmethod
    def op(worker, cmd, ok=True):
        worker.stdin.write((cmd + "\n").encode())
        worker.stdin.flush()
        Lab.ack(worker, ok)

    @staticmethod
    def ack(worker, ok):
        with selectors.DefaultSelector() as sel:
            sel.register(worker.stdout, selectors.EVENT_READ)
            output = b""
            while b"GATE " not in output:
                assert sel.select(5), "manager did not acknowledge"
                chunk = os.read(worker.stdout.fileno(), 4096)
                assert chunk, "manager exited"
                output += chunk
            assert (b"GATE OK" in output) == ok, output

    def up(self, n, expected):
        for net in (1, 2):
            link = json.loads(self.ip("f", "-j", "link", "show", f"{n}{net}").stdout)[0]
            assert ("UP" in link["flags"]) == expected, link


def paused_manager_stops_transit(lab):
    lab.promote("A", 1)
    a = lab.worker("a", 1)
    lab.probes(False)
    lab.op(a, "confirmed")
    lab.probes(True)
    start = time.monotonic()
    lab.op(a, "candidate")
    lab.probes(True)
    lab.op(a, "stale", False)
    lab.probes(True)
    time.sleep(1.6)
    lab.op(a, "candidate")
    lab.probes(True)
    a.send_signal(signal.SIGSTOP)
    assert lab.status()["owner"] == "A"
    # 即使管理进程暂停，固定下一跳的两个地址族都必须在第一笔预算内被内核截断。
    time.sleep(max(0, start + 4 - time.monotonic()))
    lab.probes(False)
    a.send_signal(signal.SIGCONT)
    lab.op(a, "candidate", False)
    lab.probes(False)
    lab.op(a, "expired", False)
    lab.probes(False)
    lab.op(a, "short")
    lab.probes(True)
    time.sleep(0.82)
    lab.probes(False)

    # 把管理进程停在真正创建元素之前。逾期才送达内核的相对 TTL 不能取得转发资格。
    lab.stop(a)
    shim = lab.root / "shim"
    shim.mkdir()
    nft = shim / "nft"
    real = shim / "real-nft"
    shutil.copy2(shutil.which("nft"), real)
    nft.write_text(
        f"""#!/bin/sh
if [ "$1" = "-f" ]; then
  batch=$(cat)
  case "$batch" in *"add element"*)
    touch "$TEST_PAUSE/parked"
    kill -STOP "$(cat "$TEST_PAUSE/manager")"
    while [ ! -f "$TEST_PAUSE/resume" ]; do sleep .02; done ;;
  esac
  printf '%s\n' "$batch" | {real} "$@"
else
  exec {real} "$@"
fi
"""
    )
    nft.chmod(0o700)
    paused = lab.worker(
        "a",
        1,
        shim,
    )
    (shim / "manager").write_text(str(paused.pid))
    lab.op(paused, "confirmed")
    paused.stdin.write(b"delayed\n")
    paused.stdin.flush()
    until = time.monotonic() + 4
    while not (shim / "parked").exists():
        assert time.monotonic() < until
        time.sleep(0.01)
    try:
        lab.probes(False)
        assert lab.status()["owner"] == "A"
        time.sleep(0.85)
    finally:
        (shim / "resume").touch()
        paused.send_signal(signal.SIGCONT)
    lab.ack(paused, False)
    lab.probes(False)


def old_owner_stays_isolated(lab):
    lab.up("a", False)
    lab.up("b", False)
    lab.probes(False)
    lab.promote("A", 1)
    past = (lab.arb / "ha-authority.json").read_bytes()
    a = lab.worker("a", 1)
    lab.op(a, "confirmed")
    lab.probes(True)
    # 节点复制通道可单独断开。它不持有角色或内核放行许可。
    peer = lab.root / "b" / "peer.sock"
    with socket.socket(socket.AF_UNIX) as listener, socket.socket(
        socket.AF_UNIX
    ) as client:
        listener.bind(str(peer))
        listener.listen(1)
        client.connect(str(peer))
        stream, _ = listener.accept()
        with stream:
            stream.shutdown(socket.SHUT_RDWR)
        assert client.recv(1) == b""
    peer.unlink()
    assert lab.status()["term"] == 1
    lab.probes(True)
    a.send_signal(signal.SIGSTOP)
    # 停用节点管理进程不影响已有角色，换任只由显式请求驱动。
    lab.probes(True)
    lab.promote("B", 2)
    lab.up("a", False)
    lab.probes(False)
    lab.pin(2)
    lab.probes(False)
    b = lab.worker("b", 2)
    lab.op(b, "confirmed")
    lab.probes(True)
    a.send_signal(signal.SIGCONT)
    lab.op(a, "confirmed")
    lab.pin(1)
    lab.probes(False)
    assert lab.cli("ha", "rejoin", "--node", "A", check=False).returncode
    lab.stop(a)
    lab.cli("ha", "rejoin", "--node", "A")
    lab.up("a", True)
    lab.probes(False)
    a = lab.worker("a", 1)
    lab.op(a, "confirmed", False)
    lab.probes(False)
    lab.stop(a)
    lab.pin(2)
    lab.probes(True)
    # 先前任期发出的换任请求到达时不能动当前主机的业务端口。
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        sock.connect(str(lab.arb / "control.sock"))
        sock.sendall(
            json.dumps(
                {
                    "promote": {
                        "node": "A",
                        "expected": {"cluster": "lab", "term": 1, "owner": "A"},
                    }
                }
            ).encode()
            + b"\n"
        )
        assert "role changed" in sock.recv(4096).decode()
    lab.probes(True)
    lab.stop(lab.server)
    lab.start()
    assert lab.status()["term"] == 2
    # 隔离读回不能覆盖新增业务端口时，保留原任期及 B 的业务。
    lab.ip("a", "link", "add", "extra", "type", "veth", "peer", "name", "extra2")
    assert lab.cli("ha", "promote", "--node", "A", check=False).returncode
    assert lab.status()["term"] == 2
    lab.probes(True)
    lab.ip("a", "link", "del", "extra")
    # 真实文件系统故障：两端隔离后，仲裁快照临时文件无法创建。
    temp = lab.arb / "state.tmp"
    temp.mkdir()
    assert lab.cli("ha", "promote", "--node", "A", check=False).returncode
    lab.up("a", False)
    lab.up("b", False)
    lab.probes(False)
    temp.rmdir()
    lab.stop(lab.server)
    lab.start()
    assert lab.status()["term"] == 2
    lab.up("a", False)
    lab.up("b", False)
    lab.stop(b)
    lab.promote("B", 2)
    lab.probes(False)
    b = lab.worker("b", 2)
    lab.op(b, "confirmed")
    lab.probes(True)
    lab.promote("A", 3)
    lab.pin(1)
    lab.probes(False)
    a = lab.worker("a", 3)
    lab.op(a, "confirmed")
    lab.probes(True)
    lab.stop(lab.server)
    witness = lab.root / "b" / "role-witness"
    saved = lab.root / "saved-witness"
    witness.rename(saved)
    assert lab.cli("ha", "arbiter", check=False).returncode
    assert not witness.exists(), "missing witness directory was recreated"
    saved.rename(witness)
    db = lab.arb / "ha-authority.json"
    current = db.read_bytes()
    db.write_bytes(past)
    res = lab.cli("ha", "arbiter", check=False)
    assert res.returncode and "checkpoint" in res.stderr
    assert db.read_bytes() == past
    db.write_bytes(current)
    lab.start()
    assert lab.status()["term"] == 3


def node_cli_timed_configuration(lab):
    def cli(n, *args, check=True):
        return run(CLI, "--state-dir", str(lab.root / n), *args, check=check)

    def wait(check):
        end = time.monotonic() + 5
        while not check():
            assert time.monotonic() < end, "node recovery timed out"
            time.sleep(0.05)

    def start(n):
        proc = subprocess.Popen([CLI, "--state-dir", str(lab.root / n), "serve"])
        lab.stack.callback(lab.stop, proc)
        wait(lambda: cli(n, "status", check=False).returncode == 0)
        return proc

    config = lab.root / "office.json"
    config.write_text('{"site":"office","value":184467440737095516188}')
    args = ["commit", "--file", str(config), "--confirm-within"]
    a = start("a")
    b = start("b")
    lab.promote("A", 1)
    wait(lambda: json.loads(cli("a", "status").stdout)["gate"] == "open")
    first = cli("a", *args, "2s")
    request = first.stderr.split("request-id ")[1].splitlines()[0]
    assert json.loads(first.stdout)["pending_id"] == 1
    # 不调用 CLI，独立读取节点持久现场，观察超时恢复。
    def rolled_back():
        with (lab.root / "a" / "ha-node.json").open() as f:
            state = json.load(f)["state"]
            return state["applied"]["version"] == 0 and state["applying"] is None

    wait(rolled_back)
    history = json.loads(cli("a", "status", "--request-id", request).stdout)["request"]
    assert history["record"]["phase"] == "expired"
    second = json.loads(cli("a", *args, "15s", "--request-id", "office2").stdout)
    assert second["pending_id"] == 2
    # 原主退出后，B 用本机已暂存的正文继承原期限。确认无需原主在线。
    lab.stop(a)
    lab.promote("B", 2)
    wait(lambda: json.loads(cli("b", "status").stdout)["current_version"] == 2)
    lab.pin(2)
    lab.probes(True)
    assert json.loads(cli("b", "status").stdout)["deadline_ms"] == second["deadline_ms"]
    assert (
        json.loads(cli("b", "confirm", "2", "--request-id", "confirm2").stdout)[
            "confirmed_version"
        ]
        == 2
    )
    lab.stop(lab.server)
    lab.stop(b)
    start("b")
    status = json.loads(cli("b", "status").stdout)
    assert status["verified"] is False and status["gate"] == "closed"
    assert status["current_version"] == 2
    lab.probes(False)
    lab.start()
    wait(lambda: json.loads(cli("b", "status").stdout)["gate"] == "open")
    lab.probes(True)
    assert (
        json.loads(cli("b", "status", "--request-id", "confirm2").stdout)["request"][
            "record"
        ]["phase"]
        == "confirmed"
    )
    assert cli("b", *args, "15s", "--request-id", "office3", check=False).returncode
    assert (
        json.loads(cli("b", "status", "--request-id", "office3").stdout)["request"][
            "record"
        ]["phase"]
        == "cancelled"
    )


if __name__ == "__main__":
    with contextlib.ExitStack() as stack:
        {
            "node_cli_timed_configuration": node_cli_timed_configuration,
            "paused_manager_stops_transit": paused_manager_stops_transit,
            "old_owner_stays_isolated": old_owner_stays_isolated,
        }[CASE](Lab(stack))
