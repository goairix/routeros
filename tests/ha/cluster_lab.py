"""通过私有套接字控制消息到达顺序，保留命名空间、邻居和内核计时器。"""
import contextlib
import json
import os
import signal
from pathlib import Path
import socket
import struct
import subprocess
import time

from gate_lab import CASE, CLI, run
from route_lab import BOTH, V4, V6, Monitor, Routers, wait


def seed(lab):
    path = lab.root / "a"
    path.mkdir(mode=0o700)
    (path / "state.lock").touch(mode=0o600)
    (path / "state.json").write_text(
        json.dumps(
            {"confirmed": {"id": 41, "config": {}}, "last_id": 41, "pending": None}
        )
    )


def start_cli(lab, node, *args):
    p = subprocess.Popen(
        [CLI, "--state-dir", str(lab.root / node), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    lab.stack.callback(lab.stop, p)
    return p


def commit(lab, node, request=None, seconds=20):
    f = lab.root / "routes.json"
    f.write_text(json.dumps(BOTH))
    args = ["commit", "--file", str(f), "--confirm-within", f"{seconds}s"]
    return start_cli(lab, node, *args, *(["--request-id", request] if request else []))


def result(p, success):
    out, error = p.communicate(timeout=12)
    assert (p.returncode == 0) == success, (p.args, p.returncode, out, error)
    print(f"cli={p.returncode} {error.strip()}", flush=True)
    return json.loads(out) if success else error


def await_state(lab, n, version, gate="open"):
    def ready():
        st = lab.status_of(n)
        return st["current_version"] == version and st["gate"] == gate

    wait(ready)


def record(lab, n, request):
    st = json.loads(lab.call(n, "status", "--request-id", request).stdout)
    print(
        json.dumps(
            {
                k: st[k]
                for k in (
                    "node",
                    "role",
                    "current_version",
                    "application",
                    "gate",
                    "request",
                )
            }
        ),
        flush=True,
    )
    return st["request"]["record"]


def promote_b(lab, request):
    lab.promote("B", 2)
    lab.pin(2)
    # 记录离线节点的实际退出码，查询存活节点时核对它自己的版本和门禁。
    for n in "ab":
        out = lab.call(n, "status", "--request-id", request, check=False)
        if out.returncode:
            assert lab.nodes[n].poll() is not None
            print(
                f"node={n} cli={out.returncode} local_application=unknown", flush=True
            )
        else:
            st = json.loads(out.stdout)
            print(
                json.dumps(
                    {
                        "node": n,
                        "cli": out.returncode,
                        "role": st["role"],
                        "version": st["current_version"],
                        "gate": st["gate"],
                        "application": st["application"],
                        "record": st["request"]["record"],
                    }
                ),
                flush=True,
            )


def candidate_probes(lab, expected):
    for family, host in [("-4", "198.51.100.7"), ("-6", "2001:db8:9::7")]:
        out = run(
            "ip",
            "netns",
            "exec",
            lab.names["x"],
            "ping",
            family,
            "-n",
            "-c",
            "1",
            "-W",
            "0.2",
            host,
            check=False,
        )
        assert out.returncode == (0 if expected else 1), (family, host, out)


def topology(lab):
    # 探针的目的地址仅可经候选静态路由到达。另用 Lab.probes 单独测基线连通性。
    for fam, host, route, via in [
        ("-4", "198.51.100.7/32", V4, "10.31.1.1"),
        ("-6", "2001:db8:9::7/128", V6, "fd42:1::1"),
    ]:
        lab.ip(
            "y",
            fam,
            "addr",
            "add",
            host,
            "dev",
            "eth2",
            *(["nodad"] if fam == "-6" else []),
        )
        lab.ip("x", fam, "route", "add", route["destination"], "via", via)
    lab.probes(True)
    candidate_probes(lab, False)


def exchange(path, data, binary=False):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(str(path))
        s.sendall(data)
        with s.makefile("rb") as f:
            return frame(f) if binary else f.readline()


def frame(f):
    prefix = f.read(4)
    if not prefix:
        return b""
    (size,) = struct.unpack(">I", prefix)
    assert 0 < size <= 8 * 1024 * 1024
    data = f.read(size)
    assert len(data) == size
    return prefix + data


def json_frame(obj):
    return json.dumps(obj).encode() + b"\n"


def replay(lab, command):
    return json.loads(
        exchange(lab.arb / "node-0.sock", json_frame({"decide": command}))
    )


@contextlib.contextmanager
def intercept(path, *, binary=False):
    """仅截留一个匹配帧。找到后立即恢复监听路径，其他节点和并行操作仍可正常通信。"""
    backup = path.with_suffix(".original")
    path.rename(backup)
    with contextlib.ExitStack() as stack:

        def restore():
            if backup.exists():
                path.unlink(missing_ok=True)
                backup.rename(path)

        stack.callback(restore)
        listener = stack.enter_context(
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        )
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(7)

        def capture(predicate, *, after=False):
            end = time.monotonic() + 8
            while time.monotonic() < end:
                conn, _ = listener.accept()
                conn.settimeout(6)
                with contextlib.ExitStack() as channel:
                    channel.enter_context(conn)
                    reader = channel.enter_context(conn.makefile("rb"))
                    if binary:
                        head = frame(reader)
                        obj = json.loads(head[4:])
                        raw = head + frame(reader) + frame(reader)
                    else:
                        raw = reader.readline()
                        obj = json.loads(raw)
                    reply = exchange(backup, raw, binary) if after else None
                    if predicate(obj, reply):
                        restore()
                        stack.enter_context(channel.pop_all())
                        return conn, raw, reply
                    conn.sendall(reply if after else exchange(backup, raw, binary))
            raise TimeoutError("matching test frame")

        yield capture


def decision(kind, request):
    def matches(obj, _):
        command = obj.get("decide") if isinstance(obj, dict) else None
        if not isinstance(command, dict) or kind not in command:
            return False
        body = command[kind]
        return (
            body["receipt"]["ticket"]["request"]
            if kind == "Activate"
            else body.get("request", body.get("id"))
        ) == request

    return matches


def cancelled_receipt_cannot_reactivate_after_restart(lab):
    with intercept(lab.root / "b" / "peer.sock", binary=True) as capture:
        client = commit(lab, "a", "sealed")
        conn, _, response = capture(lambda t, _: t["request"] == "sealed", after=True)
        receipt = json.loads(response[4:])
        assert (
            receipt["node"] == "B" and receipt["ticket"]["candidate"]["version"] == 42
        )
        conn.shutdown(socket.SHUT_RDWR)
    assert "staging failed" in result(client, False)
    assert record(lab, "b", "sealed")["phase"] == "cancelled"
    lab.stop(lab.nodes["a"])
    lab.stop(lab.nodes["b"])
    lab.stop(lab.server)
    lab.start()
    lab.start_node("b")
    promote_b(lab, "sealed")
    await_state(lab, "b", 41)
    assert "Err" in replay(
        lab, {"Activate": {"caller": receipt["ticket"]["origin"], "receipt": receipt}}
    )
    lab.probes(True)
    candidate_probes(lab, False)
    lab.cli("ha", "rejoin", "--node", "A")
    lab.start_node("a")
    await_state(lab, "a", 41, "closed")
    assert result(commit(lab, "b", "fresh"), True)["pending_id"] == 43
    candidate_probes(lab, True)


def activation_order(lab, activated):
    with intercept(lab.arb / "node-0.sock") as capture:
        client = commit(lab, "a", "order")
        _, raw, reply = capture(decision("Activate", "order"), after=activated)
        if activated:
            assert json.loads(reply)["Ok"]["record"]["phase"] == "pending"
        t = json.loads(raw)["decide"]["Activate"]["receipt"]["ticket"]
        lab.stop(lab.nodes["a"])
        result(client, False)
        promote_b(lab, "order")
        assert "Err" in json.loads(exchange(lab.arb / "node-0.sock", raw))
        await_state(lab, "b", 42 if activated else 41)
        r = record(lab, "b", "order")
        assert r["ticket"] == t and r["phase"] == (
            "pending" if activated else "cancelled"
        )
        lab.probes(True)
        candidate_probes(lab, activated)
        if activated:
            assert lab.status_of("b")["deadline_ms"] == t["deadline_ms"]
            assert (
                result(
                    start_cli(lab, "b", "confirm", "42", "--request-id", "on-b"), True
                )["confirmed_version"]
                == 42
            )
            candidate_probes(lab, True)


def promotion_precedes_activation(lab):
    activation_order(lab, False)


def activation_precedes_promotion(lab):
    activation_order(lab, True)


def stale_stage_and_cleanup_preserve_new_receipt(lab):
    peer = lab.root / "b" / "peer.sock"
    with intercept(peer, binary=True) as stage:
        first = commit(lab, "a", "old")
        conn, old_bytes, response = stage(
            lambda t, _: t["request"] == "old", after=True
        )
        old = json.loads(response[4:])["ticket"]
        with intercept(lab.arb / "node-1.sock") as probe:
            conn.shutdown(socket.SHUT_RDWR)
            result(first, False)
            # B 的后台线程已取得 42 的取消决定；延迟返回直到复制线程持久保存 43。
            cleanup, _, terminal = probe(
                lambda q, r: decision("Probe", "old")(q, r)
                and json.loads(r)["Ok"]["record"]["phase"] == "cancelled",
                after=True,
            )
            with intercept(lab.arb / "node-0.sock") as activate:
                next_cli = commit(lab, "a", "new")
                sender, raw, _ = activate(decision("Activate", "new"))
                receipt = json.loads(raw)["decide"]["Activate"]["receipt"]
                assert (
                    receipt["node"] == "B"
                    and receipt["ticket"]["candidate"]["version"] == 43
                )
                # 旧暂存帧与新登记不匹配，备机关闭连接且不给出成功回执。
                with contextlib.suppress(ConnectionResetError):
                    assert not exchange(peer, old_bytes, True)
                cleanup.sendall(terminal)
                await_state(lab, "b", 41, "closed")  # 后台清理已返回、节点可处理下一次查询。
                assert "Err" in replay(
                    lab,
                    {
                        "Activate": {
                            "caller": old["origin"],
                            "receipt": json.loads(response[4:]),
                        }
                    },
                )
                sender.sendall(exchange(lab.arb / "node-0.sock", raw))
                assert result(next_cli, True)["pending_id"] == 43
    lab.stop(lab.nodes["a"])
    promote_b(lab, "new")
    await_state(lab, "b", 43)
    assert record(lab, "b", "new")["ticket"] == receipt["ticket"]
    candidate_probes(lab, True)


def lost_final_cli_response(lab):
    with intercept(lab.root / "a" / "control.sock") as capture:
        client = commit(lab, "a")
        token = client.stderr.readline().strip().split()
        assert len(token) == 2 and token[0] == "request-id", token
        request = token[1]
        conn, _, done = capture(
            lambda q, _: q.get("ha_commit", {}).get("request") == request, after=True
        )
        assert json.loads(done)["Ok"]["current_version"] == 42
        conn.shutdown(socket.SHUT_RDWR)
    assert "待核实" in result(client, False)
    lab.stop(lab.nodes["a"])
    promote_b(lab, request)
    await_state(lab, "b", 42)
    assert record(lab, "b", request)["ticket"]["candidate"]["version"] == 42
    assert lab.call("b", "confirm", "42").returncode == 0
    candidate_probes(lab, True)


def wait_deadline(ms):
    time.sleep(max(0, ms / 1000 - time.time()) + 0.08)


def takeover_expiry(lab, late_start):
    st = result(commit(lab, "a", "expire", 4), True)
    lab.stop(lab.nodes["a"])
    if late_start:
        lab.stop(lab.nodes["b"])
        wait_deadline(st["deadline_ms"])
    promote_b(lab, "expire")
    if late_start:
        # 外侧已接线，管理进程启动和读回之前仍然没有放行资格。
        lab.probes(False)
        lab.start_node("b")
    else:
        await_state(lab, "b", 42)
        assert lab.status_of("b")["deadline_ms"] == st["deadline_ms"]
        candidate_probes(lab, True)
        wait_deadline(st["deadline_ms"])
    await_state(lab, "b", 41)
    assert record(lab, "b", "expire")["phase"] == "expired"
    lab.probes(True)
    candidate_probes(lab, False)


def takeover_then_timeout(lab):
    takeover_expiry(lab, False)


def first_start_after_deadline(lab):
    takeover_expiry(lab, True)


def delayed_activation_and_retry(lab):
    path = lab.arb / "node-0.sock"
    with intercept(path) as capture:
        client = commit(lab, "a", "delayed", 2)
        conn, _, pending = capture(decision("Activate", "delayed"), after=True)
        r = json.loads(pending)["Ok"]["record"]
        assert r["phase"] == "pending"
        wait_deadline(r["ticket"]["deadline_ms"])
        conn.sendall(pending)
        result(client, False)
    await_state(lab, "a", 41)
    assert record(lab, "a", "delayed")["phase"] == "expired"
    candidate_probes(lab, False)
    with intercept(path) as capture:
        client = commit(lab, "a", "retry")
        conn, _, pending = capture(decision("Activate", "retry"), after=True)
        ticket = json.loads(pending)["Ok"]["record"]["ticket"]
        conn.shutdown(socket.SHUT_RDWR)
        assert "待核实" in result(client, False)
    st = result(commit(lab, "a", "retry"), True)
    assert st["pending_id"] == 43 and st["deadline_ms"] == ticket["deadline_ms"]
    candidate_probes(lab, True)


def late_confirmation_reply_after_handover(lab):
    assert result(commit(lab, "a", "pending"), True)["pending_id"] == 42
    with intercept(lab.arb / "node-0.sock") as capture:
        client = start_cli(lab, "a", "confirm", "42", "--request-id", "ack")
        conn, _, reply = capture(decision("ConfirmAs", "pending"), after=True)
        assert json.loads(reply)["Ok"]["record"]["phase"] == "confirmed"
        # 旧主仍在等回包。换任与测试新主不依赖旧主管理循环。
        lab.promote("B", 2)
        lab.probes(False)
        lab.pin(2)
        await_state(lab, "b", 42)
        candidate_probes(lab, True)
        conn.sendall(reply)
        result(client, False)
    assert record(lab, "a", "ack")["phase"] == "confirmed"
    assert record(lab, "b", "ack")["phase"] == "confirmed"
    lab.pin(1)
    lab.probes(False)


def unknown_confirmation(lab, durable):
    st = result(commit(lab, "a", "uncertain", 4), True)
    candidate_probes(lab, True)
    monitor = Monitor(lab)
    with intercept(lab.arb / "node-0.sock") as capture:
        client = start_cli(lab, "a", "confirm", "42", "--request-id", "ack")
        conn, _, response = capture(decision("ConfirmAs", "uncertain"), after=durable)
        if durable:
            assert json.loads(response)["Ok"]["record"]["phase"] == "confirmed"
        lab.nodes["a"].send_signal(signal.SIGSTOP)
        lab.stop(lab.server)
        conn.shutdown(socket.SHUT_RDWR)
        wait_deadline(st["deadline_ms"])
        # 保持转发内核、探针端点与邻居存活，停的是管理进程。
        lab.probes(False)
        candidate_probes(lab, False)
        assert lab.call("b", "status").returncode == 0
        lab.stop(lab.nodes["a"])
        result(client, False)
    lab.start_node("a")
    for _ in range(2):
        assert not lab.status_of("a")["verified"]
        assert lab.call("a", "route", "reconcile", check=False).returncode
        assert lab.rows("a", V4) and lab.rows("a", V6)
        lab.probes(False)

    def deletions(text, route):
        return [
            line
            for line in text.splitlines()
            if "Deleted" in line and route["destination"] in line
        ]

    before = monitor.barrier(2)
    assert all(not deletions(before, r) for r in (V4, V6))
    lab.start()
    lab.call("a", "route", "reconcile")
    await_state(lab, "a", 42 if durable else 41)
    r = record(lab, "a", "uncertain")
    assert (
        r["phase"] == ("confirmed" if durable else "expired")
        and r["ticket"]["deadline_ms"] == st["deadline_ms"]
    )
    after = monitor.barrier(3)
    assert all(bool(deletions(after, r)) != durable for r in (V4, V6))
    lab.probes(True)
    candidate_probes(lab, durable)


def confirmation_durable_but_unanswered(lab):
    unknown_confirmation(lab, True)


def confirmation_never_delivered(lab):
    unknown_confirmation(lab, False)


def instrument_arbiter(lab):
    # 仅对此次新起的仲裁进程使用测试库。其他节点、探针和宿主继续读取真实时钟。
    so = lab.root / "arbiter-fault.so"
    run(
        "cc",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-shared",
        "-fPIC",
        str(Path(__file__).with_name("arbiter_fault.c")),
        "-o",
        str(so),
    )
    lab.stop(lab.server)
    lab.start(
        env=dict(
            os.environ,
            LD_PRELOAD=str(so),
            HA_LAB_ARBITER_DIR=str(lab.arb),
            HA_LAB_WALL=str(lab.root / "wall"),
            HA_LAB_CLOCK_HIT=str(lab.root / "clock.hit"),
            HA_LAB_SYNC_ARM=str(lab.root / "arm"),
            HA_LAB_SYNC_HIT=str(lab.root / "sync.hit"),
        )
    )
    await_state(lab, "a", 41)


def clock_boundary(lab, rewind):
    instrument_arbiter(lab)
    st = result(commit(lab, "a", "window", 4), True)
    with intercept(lab.arb / "node-0.sock") as capture:
        client = start_cli(lab, "a", "confirm", "42", "--request-id", "ack")
        conn, raw, _ = capture(decision("ConfirmAs", "window"))
        # 精确边界直接给仲裁进程 D；回拨场景保留真实 BOOTTIME 直到原窗口耗尽。
        wall = st["deadline_ms"] - (60000 if rewind else 0)
        (lab.root / "wall").write_text(str(wall))
        if rewind:
            sample = replay(lab, "Tick")["Ok"]
            assert (
                sample["record"]["phase"] == "pending"
                and 0 < sample["remaining_ms"] <= 4000
            )
            wait_deadline(st["deadline_ms"])
        rejected = exchange(lab.arb / "node-0.sock", raw)
        assert "Err" in json.loads(rejected), rejected
        assert (lab.root / "clock.hit").is_file()
        conn.sendall(rejected)
        result(client, False)
    await_state(lab, "a", 41)
    assert record(lab, "a", "window")["phase"] == "expired"
    lab.probes(True)
    candidate_probes(lab, False)


def confirmation_at_exact_deadline(lab):
    clock_boundary(lab, False)


def wall_clock_rewinds_during_confirmation(lab):
    clock_boundary(lab, True)


def directory_sync_fails_after_rename(lab):
    instrument_arbiter(lab)
    witnesses = [(lab.root / n / "role-witness" / "ha-fence.json") for n in "ab"]
    prior = [p.read_bytes() for p in witnesses]
    (lab.root / "arm").touch()
    error = result(commit(lab, "a", "io-error"), False)
    assert "待核实" in error and (lab.root / "sync.hit").is_file(), error
    disk = json.loads((lab.arb / "ha-authority.json").read_text())
    assert any(
        r["ticket"]["request"] == "io-error" and r["phase"] == "registered"
        for r in disk["state"]["records"]
    )
    assert [p.read_bytes() for p in witnesses] == prior
    assert "Err" in replay(lab, "Tick")
    assert lab.cli("ha", "promote", "--node", "B", check=False).returncode
    assert lab.status_of("b")["gate"] == "closed"
    lab.probes(True)
    candidate_probes(lab, False)
    lab.stop(lab.server)
    old = (lab.arb / "ha-authority.json").read_bytes()
    restart = lab.cli("ha", "arbiter", check=False)
    assert restart.returncode and "checkpoint" in restart.stderr, restart
    assert (lab.arb / "ha-authority.json").read_bytes() == old


def external_route_after_peer_receipt(lab):
    with intercept(lab.arb / "node-0.sock") as capture:
        client = commit(lab, "a", "drift-after-stage")
        conn, raw, _ = capture(decision("Activate", "drift-after-stage"))
        foreign = dict(V6, via="fd42:2::99")
        lab.change("a", "add", foreign)
        conn.sendall(exchange(lab.arb / "node-0.sock", raw))
        result(client, False)
    await_state(lab, "a", 41)
    assert record(lab, "a", "drift-after-stage")["phase"] == "cancelled"
    assert lab.rows("a", V6)[0]["gateway"] == foreign["via"]
    assert not lab.rows("a", V4) and not lab.rows("b", V6)
    assert not any(
        r["managed"] for r in json.loads(lab.call("a", "route", "show").stdout)
    )
    lab.change("a", "del", foreign)
    assert result(commit(lab, "a", "retry-drift"), True)["pending_id"] == 43
    candidate_probes(lab, True)


def delayed_time_sample(lab):
    st = result(commit(lab, "a", "sample", 4), True)
    events = Monitor(lab)
    with intercept(lab.arb / "node-0.sock") as capture:
        conn, _, reply = capture(
            lambda q, r: q == {"decide": "Tick"}
            and json.loads(r)["Ok"]["record"]["phase"] == "pending",
            after=True,
        )
        # 延迟已生成的样本，并让随后的查询失败。即使暂时关门也不能提前撤下候选。
        lab.stop(lab.server)
        time.sleep(0.65)
        conn.sendall(reply)
        time.sleep(max(0, st["deadline_ms"] / 1000 - time.time() - 0.45))
        snap = events.barrier(2)
        assert time.time() * 1000 < st["deadline_ms"]
        assert all(lab.rows("a", r) for r in (V4, V6))
        assert not any(
            "Deleted" in line and any(r["destination"] in line for r in (V4, V6))
            for line in snap.splitlines()
        )
    await_state(lab, "a", 41)
    assert time.time() * 1000 >= st["deadline_ms"]
    lab.probes(True)
    candidate_probes(lab, False)


if __name__ == "__main__":
    with contextlib.ExitStack() as cleanup:
        lab = Routers(cleanup, seed)
        topology(lab)
        globals()[CASE](lab)
