"""通过私有套接字控制消息到达顺序，保留命名空间、邻居和内核计时器。"""
import contextlib
import json
import signal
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
    lab.promote("B", 2)
    lab.pin(2)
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


if __name__ == "__main__":
    with contextlib.ExitStack() as cleanup:
        lab = Routers(cleanup, seed)
        topology(lab)
        globals()[CASE](lab)
