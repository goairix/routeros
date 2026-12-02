"""通过私有套接字控制消息到达顺序，保留命名空间、邻居和内核计时器。"""
import contextlib
import json
import os
import signal
from pathlib import Path
import socket
import subprocess
import time

from gate_lab import CASE, CLI, run
from messages import decision, exchange, intercept, replay
from route_lab import BOTH, V4, V6, Monitor, Routers, seed_owned, wait
# 场景入口由文件末尾按 Cargo 测试名查找。
from warm_neighbors import warm_neighbor_forwarding_after_takeover  # noqa: F401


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


def topology(lab, managed=False):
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
    candidate_probes(lab, managed)


def shell(lab, node, lines, check=True):
    return subprocess.run(
        [CLI, "--state-dir", str(lab.root / node), "shell"],
        input=lines,
        text=True,
        capture_output=True,
        timeout=15,
        check=check,
    )


def shared_addresses_follow_fenced_owner(lab):
    address_handover(lab, expire=False)


def takeover_blocks_on_duplicate_ipv6_gateway(lab):
    """WAN 上的 IPv6 网关已被占用时，备机必须报告冲突并保持双栈转发关闭。"""
    vips = [{"dev": f"eth{net}", "cidr": f"fd42:{net}::99/64"} for net in (1, 2)]
    lab.confirm(
        lab.commit(
            {"interface_addresses": {"format": 1, "nodes": {}, "virtual": vips}},
            "dad-takeover",
        )
    )
    lab.stop(lab.nodes["a"])
    # 先断开旧主的 WAN 端口，让独立业务端正常完成 DAD 并成为地址的实际持有者。
    lab.ip("f", "link", "set", "a2", "down")
    wan = vips[1]
    lab.ip("y", "addr", "add", wan["cidr"], "dev", wan["dev"])

    def peer_owns_gateway():
        link = json.loads(lab.ip("y", "-j", "addr", "show", "dev", wan["dev"]).stdout)[
            0
        ]
        return any(
            row["local"] == "fd42:2::99"
            and not (row.get("tentative") or row.get("dadfailed"))
            for row in link["addr_info"]
        )

    wait(peer_owns_gateway)
    lab.promote("B", 2)

    def blocked():
        status = lab.status_of("b")
        assert status["gate"] == "closed", status
        return any(
            "IPv6 DAD failed: fd42:2::99/64" in msg for msg in status["conflicts"]
        )

    wait(blocked)
    # 两端固定使用 B 的 MAC，排除邻居缓存仍指向旧主造成的丢包。
    lab.pin(2)
    lab.probes(False)
    assert blocked() and peer_owns_gateway()


def shared_addresses_expire_after_takeover(lab):
    address_handover(lab, expire=True)


def address_handover(lab, expire):
    def node_addr(host):
        return {"dev": "eth1", "cidr": f"10.31.1.{host}/24"}

    vips = ["10.31.1.99", "fd42:1::99"]
    config = {
        "interface_addresses": {
            "format": 1,
            "nodes": {"A": [node_addr(11)], "B": [node_addr(12)]},
            "virtual": [],
        }
    }
    if expire:
        base = lab.commit(config, "node-addresses")
    else:
        commands = [
            f"set nodes {n} interfaces eth1 address {rows[0]['cidr']}"
            for n, rows in config["interface_addresses"]["nodes"].items()
        ]
        output = shell(
            lab,
            "a",
            "\n".join(
                ["configure", *commands, "compare", "commit --confirm-within 30s"]
            ),
        )
        assert all("+ " + cmd in output.stdout for cmd in commands)
        base = lab.status_of("a")["pending_id"]
    lab.confirm(base)

    def addresses(n):
        link = json.loads(lab.ip(n, "-j", "addr", "show", "dev", "eth1").stdout)[0]
        return {a["local"] for a in link["addr_info"]}

    def probe(n):
        for fam, vip in zip(["-4", "-6"], vips):
            lab.ip("x", fam, "neigh", "flush", "to", vip, "dev", "eth1")
            run(
                "ip",
                "netns",
                "exec",
                lab.names["x"],
                "ping",
                fam,
                "-c",
                "1",
                "-W",
                "2",
                vip,
            )
            neigh = json.loads(
                lab.ip("x", "-j", fam, "neigh", "show", "to", vip).stdout
            )
            assert len(neigh) == 1 and neigh[0]["lladdr"] == lab.mac(1, n), neigh

    assert "10.31.1.11" in addresses("a") and "10.31.1.12" in addresses("b")
    config["interface_addresses"]["virtual"] = [
        {"dev": "eth1", "cidr": vips[0] + "/24"},
        {"dev": "eth1", "cidr": vips[1] + "/64"},
    ]
    # 对端任一待接管的 VIP 已被占用，整次提交就应在激活前被拒绝。
    lab.ip("b", "addr", "add", vips[0] + "/24", "dev", "eth1")
    lab.commit(config, "occupied-vip", ok=False)
    assert vips[0] not in addresses("a")
    lab.ip("b", "addr", "del", vips[0] + "/24", "dev", "eth1")
    if expire:
        version = lab.commit(config, "shared-vips", seconds=12)
    else:
        commands = [
            f"set ha virtual-address {entry['cidr']} dev eth1"
            for entry in config["interface_addresses"]["virtual"]
        ]
        output = shell(
            lab,
            "a",
            "\n".join(
                ["configure", *commands, "compare", "commit --confirm-within 45s"]
            ),
        )
        assert all("+ " + cmd in output.stdout for cmd in commands)
        version = lab.status_of("a")["pending_id"]
    deadline = lab.status_of("a")["deadline_ms"]
    probe(1)
    assert not set(vips) & addresses("b")
    lab.stop(lab.nodes["a"])
    lab.promote("B", 2)
    await_state(lab, "b", version)
    assert lab.status_of("b")["deadline_ms"] == deadline
    probe(2)
    assert lab.cli("ha", "rejoin", "--node", "A", check=False).returncode
    if expire:
        await_state(lab, "b", base)
        assert not set(vips) & addresses("b")
    else:
        lab.call("b", "confirm", str(version))
    lab.start_node("a")
    wait(lambda: not set(vips) & addresses("a"))
    lab.cli("ha", "rejoin", "--node", "A")
    assert "10.31.1.11" in addresses("a") and "10.31.1.12" in addresses("b")
    assert "10.31.1.12" not in addresses("a") and "10.31.1.11" not in addresses("b")
    if not expire:
        probe(2)


def withdrawn_vip_cannot_reappear_on_rejoin(lab):
    vip = {"dev": "eth1", "cidr": "fd42:1::98/64"}
    config = {"interface_addresses": {"format": 1, "nodes": {}, "virtual": [vip]}}
    base = lab.commit(config, "initial-vip")
    lab.confirm(base)
    config["interface_addresses"]["virtual"] = []
    pending = lab.commit(config, "withdraw-vip", seconds=12)
    lab.stop(lab.nodes["a"])
    lab.promote("B", 2)
    await_state(lab, "b", pending)
    # 原主内核已空，但其磁盘仍有能在补偿时重新添加 VIP 的日志。
    assert lab.cli("ha", "rejoin", "--node", "A", check=False).returncode
    lab.start_node("a")
    wait(lambda: lab.status_of("a")["address_state"]["journal"] is None)
    lab.cli("ha", "rejoin", "--node", "A")
    await_state(lab, "b", base)
    for n in "ab":
        info = json.loads(lab.ip(n, "-j", "addr", "show", "dev", "eth1").stdout)[0][
            "addr_info"
        ]
        assert any(a["local"] == "fd42:1::98" for a in info) == (n == "b")


def address_plan_selects_node_and_virtual(lab):
    path = lab.root / "addresses.json"
    rows = {
        node.upper(): [{"dev": "eth1", "cidr": f"192.0.2.{host}/24"}]
        for node, host in (("a", 10), ("b", 11))
    }
    vip = [{"dev": "eth1", "cidr": "192.0.2.1/24"}]
    path.write_text(
        json.dumps(
            {"interface_addresses": {"format": 1, "nodes": rows, "virtual": vip}}
        )
    )
    args = ["interface", "address", "check", "--file", str(path)]
    for n in ("a", "b"):
        view = json.loads(lab.call(n, *args).stdout)
        assert view["node"] == n.upper() and view["node_addresses"] == rows[n.upper()]
        assert view["virtual"] == vip
    assert lab.cli(*args, check=False).returncode != 0


def interface_inventory_is_node_local(lab):
    # 两个节点有同名出口和地址，以各自的 MAC 区分接口归属。
    for n, num in (("a", 1), ("b", 2)):
        rows = json.loads(lab.call(n, "interface", "show", "eth1").stdout)
        assert len(rows) == 1 and rows[0]["address"] == lab.mac(1, num)
        assert rows[0]["ifname"] == "eth1"
    assert lab.cli("interface", "show", check=False).returncode != 0


def interactive_commit_and_confirm_after_takeover(lab):
    # 备机可以查询角色，但只有持有任期的主机才能签发草稿。
    assert json.loads(shell(lab, "b", "show ha\n").stdout)["node"] == "B"
    assert shell(lab, "b", "configure\n", check=False).returncode != 0
    commands = [
        "set routing static {destination} metric {metric} via {via} dev {dev}".format(
            **r
        )
        for r in (V4, V6)
    ]
    client = shell(
        lab,
        "a",
        "\n".join(["configure", *commands, "compare", "commit --confirm-within 30s"]),
    )
    assert "待确认版本 42" in client.stdout
    request = client.stderr.split("request-id ")[1].strip()
    first = record(lab, "a", request)
    assert first["phase"] == "pending"
    candidate_probes(lab, True)

    lab.stop(lab.nodes["a"])
    promote_b(lab, request)
    await_state(lab, "b", 42)
    before = json.loads(
        shell(lab, "b", f"show transaction --request-id {request}\n").stdout
    )
    assert before["deadline_ms"] == first["ticket"]["deadline_ms"]
    confirmed = json.loads(shell(lab, "b", "confirm 42\n").stdout)
    assert confirmed["confirmed_version"] == 42 and confirmed["pending_id"] is None
    candidate_probes(lab, True)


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
        wall = -60000 if rewind else st["deadline_ms"]
        (lab.root / "wall").write_text(str(wall))
        assert time.time() * 1000 < st["deadline_ms"]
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


def seed_standby_conflict(lab):
    seed_owned(lab)
    lab.change("b", "add", V4)


def standby_bootstrap_preserves_identical_external_route(lab):
    wait(lambda: lab.status_of("b")["application"] == "partial")
    st = lab.status_of("b")
    assert (
        st["gate"] == "closed"
        and st["route_conflicts"][0]["destination"] == V4["destination"]
    ), st
    assert not lab.rows("b", V6) and lab.rows("b", V4)[0]["gateway"] == V4["via"]
    assert not any(
        r["managed"] for r in json.loads(lab.call("b", "route", "show").stdout)
    )
    result(commit(lab, "a", "before-catchup"), False)
    lab.change("b", "del", V4)
    lab.call("b", "route", "reconcile")
    await_state(lab, "b", 1, "closed")
    assert (
        len(
            [
                r
                for r in json.loads(lab.call("b", "route", "show").stdout)
                if r["managed"]
            ]
        )
        == 2
    )
    assert result(commit(lab, "a", "after-catchup"), True)["pending_id"] > 1


if __name__ == "__main__":
    with contextlib.ExitStack() as cleanup:
        conflict = CASE == "standby_bootstrap_preserves_identical_external_route"
        if CASE == "wan_gate":
            from wan_lab import setup, wan_gate
            def prepare(lab):
                seed(lab)
                setup(lab)
            lab=Routers(cleanup,prepare)
        elif CASE in ("ebgp_takeover","ebgp_session_fence"):
            from ebgp_lab import BgpRouters,ebgp_takeover,ebgp_session_fence
            lab=BgpRouters(cleanup,seed)
        elif CASE == "ospf_takeover_and_rollback":
            from ospf_lab import OspfRouters, ospf_takeover_and_rollback
            lab = OspfRouters(cleanup, seed)
        else:
            lab = Routers(cleanup, seed_standby_conflict if conflict else seed)
        if CASE != "wan_gate":
            topology(lab, managed=conflict)
        globals()[CASE](lab)
