"""测试专用的单帧代理；只在夹具创建的 Unix 路径上交换真实消息。"""
import contextlib
import json
import socket
import struct
import time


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
