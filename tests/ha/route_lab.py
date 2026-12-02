"""HA 双节点路由测试只操作由 Lab 新建的命名空间。"""
import contextlib
import json
import os
import signal
import socket
import threading
import subprocess
import time

from gate_lab import Lab, CLI, CASE, run

V4 = {"destination": "198.51.100.0/24", "via": "10.31.2.2", "dev": "eth2", "metric": 42}
V6 = {"destination": "2001:db8:9::/64", "via": "fd42:2::2", "dev": "eth2", "metric": 42}
BOTH = {"routes": [V4, V6]}


def wait(fn):
    end = time.monotonic() + 12
    while not fn():
        assert time.monotonic() < end, "node convergence timed out"
        time.sleep(0.06)


class Routers(Lab):
    def __init__(self, stack, seed=lambda _: None):
        super().__init__(stack, seed)
        self.nodes = {}
        self.start_node("a")
        self.start_node("b")
        self.promote("A", 1)
        self.cli("ha", "rejoin", "--node", "B")
        wait(lambda: self.status_of("a")["gate"] == "open")

    def call(self, n, *args, check=True):
        return run(CLI, "--state-dir", str(self.root / n), *args, check=check)

    def start_node(self, n):
        p = subprocess.Popen([CLI, "--state-dir", str(self.root / n), "serve"])
        self.nodes[n] = p
        self.stack.callback(self.stop, p)
        wait(
            lambda: p.poll() is None
            and self.call(n, "status", check=False).returncode == 0
        )

    def status_of(self, n):
        return json.loads(self.call(n, "status").stdout)

    def commit(self, config, request, seconds=20, ok=True):
        f = self.root / "input.json"
        f.write_text(json.dumps(config))
        out = self.call(
            "a",
            "commit",
            "--file",
            str(f),
            "--confirm-within",
            f"{seconds}s",
            "--request-id",
            request,
            check=ok,
        )
        if ok:
            return json.loads(out.stdout)["pending_id"]
        assert out.returncode, out.stdout
        return out.stderr

    def confirm(self, v):
        self.call("a", "confirm", str(v))
        wait(lambda: self.status_of("b")["current_version"] == v)

    def rows(self, n, r):
        fam = "-6" if ":" in r["destination"] else "-4"
        return json.loads(
            self.ip(
                n,
                "-j",
                fam,
                "route",
                "show",
                "table",
                "main",
                "exact",
                r["destination"],
            ).stdout
        )

    def change(self, n, action, r):
        args = [
            "route",
            action,
            r["destination"],
            "metric",
            str(r["metric"]),
            "proto",
            "static",
            "dev",
            r["dev"],
        ]
        if "via" in r:
            args += ["via", r["via"]]
        self.ip(n, *args)


def dual_stack_preflight_and_inheritance(lab):
    idx = lambda n: json.loads(lab.ip(n, "-j", "link", "show", "eth2").stdout)[0][
        "ifindex"
    ]
    assert idx("a") != idx("b")
    # 即使所有属性与请求一致，备机的人工条目也不能被认领。
    lab.change("b", "add", V6)
    refusal = lab.commit(BOTH, "foreign", ok=False)
    assert V6["destination"] in refusal and "B" in refusal, refusal
    assert not lab.rows("a", V4) and not lab.rows("a", V6)
    assert lab.rows("b", V6)
    lab.change("b", "del", V6)
    v = lab.commit(BOTH, "install")
    for host, r in [("198.51.100.7", V4), ("2001:db8:9::7", V6)]:
        assert r["via"] in lab.ip("a", "route", "get", host).stdout
    lab.confirm(v)
    for n in "ab":
        owned = [
            x for x in json.loads(lab.call(n, "route", "show").stdout) if x["managed"]
        ]
        assert len(owned) == 2
    v = lab.commit({"site": "office"}, "inherit")
    lab.confirm(v)
    foreign = dict(V4, metric=99)
    lab.change("a", "add", foreign)
    v = lab.commit({"routes": []}, "clear")
    lab.confirm(v)
    assert [r["metric"] for r in lab.rows("a", V4)] == [99]
    assert not lab.rows("b", V4) and not lab.rows("a", V6)

    # B 在原期限内以本机接口接管待确认的双栈路径，旧主离线不妨碍确认。
    pending = lab.commit(BOTH, "takeover")
    deadline = lab.status_of("a")["deadline_ms"]
    lab.stop(lab.nodes["a"])
    lab.promote("B", 2)
    wait(lambda: lab.status_of("b")["current_version"] == pending)
    assert lab.status_of("b")["deadline_ms"] == deadline
    for host, r in [("198.51.100.7", V4), ("2001:db8:9::7", V6)]:
        assert r["via"] in lab.ip("b", "route", "get", host).stdout
    lab.call("b", "confirm", str(pending))
    lab.cli("ha", "rejoin", "--node", "A")
    lab.start_node("a")
    wait(
        lambda: lab.status_of("a")["confirmed_version"] == pending
        and lab.status_of("a")["route_phase"] is None
    )


class Monitor:
    """前后哨兵事件保证内核监视器覆盖整个断言区间。"""

    def __init__(self, lab):
        self.lab = lab
        self.file = lab.root / "events"
        f = lab.stack.enter_context(self.file.open("wb"))
        p = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                lab.names["a"],
                "stdbuf",
                "-oL",
                "ip",
                "monitor",
                "route",
            ],
            stdout=f,
        )
        lab.stack.callback(lab.stop, p)
        self.barrier(1)

    def barrier(self, num):
        key = f"198.18.254.{num}"

        def seen():
            self.lab.ip("a", "route", "add", "blackhole", key)
            self.lab.ip("a", "route", "del", "blackhole", key)
            return key in self.file.read_text()

        wait(seen)
        return self.file.read_text()


def partial_apply_and_external_conflict(lab):
    events = Monitor(lab)
    bad = dict(V6, via="2001:db8:ffff::1")
    lab.commit({"routes": [V4, bad]}, "invalid-gw", ok=False)
    wait(lambda: lab.status_of("a")["gate"] == "open" and not lab.rows("a", V4))
    text = events.barrier(2)
    assert V4["destination"] in text and f'Deleted {V4["destination"]}' in text, text
    v = lab.commit(BOTH, "drift", 5)
    lab.change("a", "replace", dict(V4, via="10.31.2.99"))
    assert lab.call("a", "confirm", str(v), check=False).returncode
    wait(lambda: lab.status_of("a")["route_phase"] == "conflict")
    st = lab.status_of("a")
    assert st["application"] == "partial" and st["gate"] == "closed", st
    assert st["route_conflicts"][0]["destination"] == V4["destination"], st
    assert not lab.rows("a", V6) and lab.rows("a", V4)[0]["gateway"] == "10.31.2.99"
    lab.commit({"routes": []}, "blocked", ok=False)
    refused = lab.call("a", "route", "reconcile", check=False)
    assert refused.returncode and V4["destination"] in refused.stderr, refused.stderr
    lab.change("a", "del", dict(V4, via="10.31.2.99"))
    lab.call("a", "route", "reconcile")
    lab.confirm(lab.commit(BOTH, "recovered"))


def offline_conflict_and_unconfirmed_restart(lab):
    # 进程仍活着时，有原期限及独占证据。外部改写只阻塞自己的键。
    lab.commit(BOTH, "offline-drift", 5)
    foreign = dict(V4, via="10.31.2.99")
    lab.change("a", "replace", foreign)
    wait(lambda: lab.status_of("a")["application"] == "partial")
    assert lab.status_of("a")["route_conflicts"][0]["destination"] == V4["destination"]
    lab.stop(lab.server)
    wait(lambda: not lab.rows("a", V6))
    assert lab.rows("a", V4)[0]["gateway"] == foreign["via"]
    assert lab.status_of("a")["gate"] == "closed"
    assert lab.call("a", "route", "reconcile", check=False).returncode
    lab.change("a", "del", foreign)
    wait(lambda: lab.status_of("a")["gate"] == "open")
    lab.start()

    # 同样没有确认，但重启丢失了时间证据，必须等仲裁恢复后才可回滚。
    lab.commit(BOTH, "unconfirmed-restart", 4)
    deadline = lab.status_of("a")["deadline_ms"] / 1000
    lab.stop(lab.nodes["a"])
    lab.stop(lab.server)
    time.sleep(max(0, deadline - time.time()) + 0.05)
    lab.start_node("a")
    assert not lab.status_of("a")["verified"]
    assert lab.call("a", "route", "reconcile", check=False).returncode
    assert lab.rows("a", V4) and lab.rows("a", V6)
    lab.start()
    lab.call("a", "route", "reconcile")
    assert not lab.rows("a", V4) and not lab.rows("a", V6)


def seed_owned(lab):
    def command(*args):
        return [
            "ip",
            "netns",
            "exec",
            lab.names["a"],
            CLI,
            "--state-dir",
            str(lab.root / "a"),
            *args,
        ]

    p = subprocess.Popen(command("serve"))
    try:
        wait(lambda: run(*command("status"), check=False).returncode == 0)
        f = lab.root / "standalone.json"
        f.write_text(json.dumps(BOTH))
        assert (
            json.loads(
                run(
                    *command("commit", "--file", str(f), "--confirm-within", "30s")
                ).stdout
            )["pending_id"]
            == 1
        )
        run(*command("confirm", "1"))
    finally:
        lab.stop(p)


def seed_opaque(lab):
    path = lab.root / "a"
    path.mkdir(mode=0o700)
    (path / "state.lock").touch(mode=0o600)
    (path / "state.json").write_text(
        json.dumps(
            {"confirmed": {"id": 1, "config": BOTH}, "last_id": 1, "pending": None}
        )
    )


def bootstrap_ownership_and_standby_catchup():
    digests = []
    for seed, owned in [(seed_opaque, False), (seed_owned, True)]:
        with contextlib.ExitStack() as stack:
            lab = Routers(stack, seed)
            wait(lambda: lab.status_of("b")["current_version"] == 1)
            base = json.loads((lab.arb / "ha-bootstrap.json").read_text())["state"][
                "base"
            ]
            digests.append(base["digest"])
            for n in "ab":
                st = json.loads((lab.root / n / "ha-node.json").read_text())["state"][
                    "routes"
                ]
                local_idx = json.loads(lab.ip(n, "-j", "link", "show", "eth2").stdout)[
                    0
                ]["ifindex"]
                assert [i["ifindex"] for i in st["owned"]] == (
                    [local_idx] * 2 if owned else []
                )
                assert bool(lab.rows(n, V4)) == owned and bool(lab.rows(n, V6)) == owned
            lab.confirm(lab.commit({"site": "inherit"}, "inherit-seed"))
            assert bool(lab.rows("a", V4)) == owned
    assert digests[0] != digests[1]


@contextlib.contextmanager
def lose_confirmation(lab):
    """只截断 A 的确认回执。仲裁器发出完整的 Confirmed 后立即停止 A。"""
    path = lab.arb / "node-0.sock"
    real = lab.arb / "original.sock"
    path.rename(real)
    hit = threading.Event()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(0.2)
        stop = threading.Event()

        def forward():
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                with conn, socket.socket(
                    socket.AF_UNIX, socket.SOCK_STREAM
                ) as upstream:
                    upstream.settimeout(4)
                    conn.settimeout(4)
                    with conn.makefile("rb") as src, upstream.makefile("rb") as dst:
                        request = src.readline()
                        upstream.connect(str(real))
                        upstream.sendall(request)
                        response = dst.readline()
                        if "ConfirmAs" in json.loads(request).get("decide", {}):
                            assert (
                                json.loads(response)["Ok"]["record"]["phase"]
                                == "confirmed"
                            ), response
                            os.kill(lab.nodes["a"].pid, signal.SIGSTOP)
                            hit.set()
                            return
                        conn.sendall(response)

        thread = threading.Thread(target=forward, daemon=True)
        thread.start()
        try:
            yield hit
        finally:
            stop.set()
            thread.join(timeout=5)
            assert not thread.is_alive()
            path.unlink()
            real.rename(path)


def confirmed_reply_lost_before_restart(lab):
    v = lab.commit(BOTH, "commit-first", 5)
    deadline = lab.status_of("a")["deadline_ms"] / 1000
    events = Monitor(lab)
    with lose_confirmation(lab) as hit:
        client = subprocess.Popen(
            [
                CLI,
                "--state-dir",
                str(lab.root / "a"),
                "confirm",
                str(v),
                "--request-id",
                "ack",
            ]
        )
        lab.stack.callback(lab.stop, client)
        assert hit.wait(4), "confirmation was not durable"
        lab.stop(lab.nodes["a"])
        assert client.wait(timeout=5) != 0
    lab.stop(lab.server)
    # 磁盘仍是待确认候选。跨过原期限重启，查询与恢复都不可擅自回滚。
    time.sleep(max(0, deadline - time.time()) + 0.05)
    lab.start_node("a")
    assert not lab.status_of("a")["verified"]
    assert lab.call("a", "route", "reconcile", check=False).returncode
    lab.start()
    lab.call("a", "route", "reconcile")
    st = lab.status_of("a")
    assert st["gate"] == "open" and st["confirmed_version"] == v
    assert (
        json.loads(lab.call("a", "status", "--request-id", "ack").stdout)["request"][
            "record"
        ]["phase"]
        == "confirmed"
    )
    text = events.barrier(2)
    for r in [V4, V6]:
        assert lab.rows("a", r)[0]["gateway"] == r["via"]
        assert not any(
            r["destination"] in line and "Deleted" in line for line in text.splitlines()
        ), text


if __name__ == "__main__":
    if CASE == "bootstrap_ownership_and_standby_catchup":
        bootstrap_ownership_and_standby_catchup()
    else:
        with contextlib.ExitStack() as stack:
            {
                "dual_stack_preflight_and_inheritance": dual_stack_preflight_and_inheritance,
                "offline_conflict_and_unconfirmed_restart": offline_conflict_and_unconfirmed_restart,
                "partial_apply_and_external_conflict": partial_apply_and_external_conflict,
                "confirmed_reply_lost_before_restart": confirmed_reply_lost_before_restart,
            }[CASE](Routers(stack))
