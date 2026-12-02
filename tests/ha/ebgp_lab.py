"""两台企业节点和两个独立运营商 AS；对端直接观测双栈路径以及会话失效。"""
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
from route_lab import Routers
from gate_lab import run, CLI
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ospf"))
from lab import Router, wait  # noqa: E402

sys.path.append(str(Path(__file__).resolve().parents[1] / "bgp"))
from updates import events  # noqa: E402


def hosts(index, n):
    return [f"10.82.{index}.{n}", f"fd82:{index}::{n}"]


PREFIX = ["198.18.55.8/32", "2001:db8:55::8/128"]


class BgpRouters(Routers):
    def __init__(self, stack, seed):
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        root.chmod(0o755)
        self.engines = {}

        def prepare(lab):
            seed(lab)
            for n in "abyz":
                r = Router(root, n, stack, lab.names.get(n))
                self.engines[n] = r
                if n == "z":
                    lab.ip(
                        "f",
                        "link",
                        "add",
                        "carrier2",
                        "type",
                        "veth",
                        "peer",
                        "name",
                        "eth2",
                        "netns",
                        r.ns,
                    )
                    lab.ip("f", "link", "set", "carrier2", "master", "br2", "up")
                    r.ip("link", "set", "eth2", "up")
                for idx in (1, 2):
                    if n in "yz" and n != "yz"[idx - 1]:
                        continue
                    for j, h in enumerate(hosts(idx, {"a": 31, "b": 32}.get(n, 2))):
                        r.ip(
                            "addr",
                            "add",
                            h + ("/64" if j else "/24"),
                            "dev",
                            "eth2",
                            *(["nodad"] if j else []),
                        )
                for daemon in ("zebra", "bgpd"):
                    r.daemon(daemon)
            for n in "ab":
                for p, via in zip(PREFIX, ("10.31.1.2", "fd42:1::2")):
                    lab.ip(
                        n,
                        "route",
                        "add",
                        p,
                        "via",
                        via,
                        "dev",
                        "eth1",
                        "proto",
                        "static",
                    )
            for j, (p, gw) in enumerate(zip(PREFIX, ("10.31.1.1", "fd42:1::1"))):
                lab.ip("x", "addr", "add", p, "dev", "eth1", *(["nodad"] if j else []))
                lab.ip("x", "-6" if j else "-4", "route", "add", "default", "via", gw)

        super().__init__(stack, prepare)

    def call(self, n, *args, check=True):
        if args[0] in ("commit", "confirm"):
            return subprocess.run(
                [CLI, "--state-dir", self.root / n, *args],
                capture_output=True,
                text=True,
                check=check,
                timeout=30,
            )
        return super().call(n, *args, check=check)

    def node_env(self, n):
        return self.engines[n].env


def enabled(lab):
    nodes = {}
    for n, h in (("A", 31), ("B", 32)):
        peers = []
        for idx in (1, 2):
            for j, peer in enumerate(hosts(idx, 2)):
                peers.append(
                    {
                        "address": peer,
                        "remote_as": 65020 + idx,
                        "import": ["::/0" if j else "0.0.0.0/0"],
                        "export": [PREFIX[j]] if idx == 1 else [],
                    }
                )
        nodes[n] = {
            "bgp": {"local_as": 65010, "router_id": f"192.0.2.{h}", "neighbors": peers}
        }
    for idx, n in enumerate("yz", 1):
        r = lab.engines[n]
        r.ip("route", "add", "blackhole", "default")
        r.ip("-6", "route", "add", "blackhole", "default")
        cfg = [
            f"router bgp {65020+idx}",
            f"bgp router-id 192.0.2.{idx}",
            "no bgp default ipv4-unicast",
            "no bgp ebgp-requires-policy",
        ]
        for h in [31, 32]:
            for a in hosts(idx, h):
                cfg.extend(
                    [
                        f"neighbor {a} remote-as 65010",
                        f"neighbor {a} timers 1 3",
                        f"neighbor {a} timers connect 1",
                    ]
                )
        for j, af in enumerate(["ipv4", "ipv6"]):
            cfg += [
                f"address-family {af} unicast",
                f"network {'::/0' if j else '0.0.0.0/0'}",
                *(f"neighbor {hosts(idx,h)[j]} activate" for h in (31, 32)),
                "exit-address-family",
            ]
        r.vty(
            "bgpd",
            "configure terminal",
            f"dump bgp updates {r.frr / 'received.mrt'}",
            *cfg,
            "end",
        )
    config = {"protocols": {"format": 1, "nodes": nodes}}
    b = lab.engines["b"]
    lab.stop(b.processes["bgpd"])
    failure = lab.commit(config, "peer-offline", ok=False)
    assert "staging failed" in failure or "B:" in failure, failure
    b.daemon("bgpd")
    v = lab.commit(config, "enable-ebgp", 45)
    lab.confirm(v)
    wait(lambda: published(lab, 31) and not published(lab, 32), 45)
    # 重启备机 bgpd 后须自行恢复入站学习，同时保持出站拒绝。
    lab.stop(b.processes["bgpd"])
    b.daemon("bgpd")
    for n in "ab":
        for idx in (1, 2):
            for j, af in enumerate(("ipv4", "ipv6")):
                peer = hosts(idx, 2)[j]

                def inbound():
                    raw = lab.engines[n].vty(
                        "bgpd",
                        f"show bgp {af} unicast neighbors {peer} routes json",
                        check=False,
                    )
                    return raw.returncode == 0 and (
                        "::/0" if j else "0.0.0.0/0"
                    ) in json.loads(raw.stdout).get("routes", {})

                wait(inbound, 55)
        state = json.loads(
            lab.call(n, "protocols", "show", "bgp", "neighbor", hosts(1, 2)[0]).stdout
        )
        assert (
            state["version"] == v
            and state["role"]["owner"] == "A"
            and state["publish_permitted"] == (n == "a")
        ), state
    assert not any(visible(lab, "y", 32, j) for j in (0, 1))
    return config, v


def visible(lab, carrier, h, j):
    idx = "yz".index(carrier) + 1
    raw = lab.engines[carrier].vty(
        "bgpd", f"show bgp {'ipv6' if j else 'ipv4'} unicast {PREFIX[j]} json"
    )
    return any(
        p.get("peer", {}).get("peerId") == hosts(idx, h)[j]
        for p in json.loads(raw.stdout).get("paths", [])
    )


def published(lab, h):
    return all(visible(lab, "y", h, j) for j in (0, 1))


def verify_service(lab):
    for j, p in enumerate(PREFIX):
        peer = hosts(1, 2)[j]
        wait(
            lambda: run(
                "ip",
                "netns",
                "exec",
                lab.names["y"],
                "ping",
                "-c",
                "1",
                "-W",
                "1",
                "-I",
                peer,
                p.split("/")[0],
                check=False,
            ).returncode
            == 0,
            15,
        )


def history(lab):
    for idx, n in enumerate("yz", 1):
        r = lab.engines[n]
        r.vty("bgpd", "configure terminal", "no dump bgp updates", "end")
        trace = events(r.frr / "received.mrt")
        for stamp, addr, action, p in trace:
            assert idx == 1 and any(
                addr == hosts(1, h)[j] and p == PREFIX[j]
                for h in (31, 32)
                for j in (0, 1)
            ), (stamp, addr, action, p)
        if idx == 1:
            assert trace
        print("HA provider", idx, "UPDATE history", trace, flush=True)


def ebgp_session_fence(lab):
    config, _ = enabled(lab)
    # 同一 WAN 上的 OSPF 邻接使用 4 秒 dead timer，覆盖管理进程暂停的整个窗口。
    for n, rid in (("a", "192.0.2.31"), ("y", "192.0.2.2")):
        r = lab.engines[n]
        r.daemon("ospfd")
        r.vty(
            "ospfd",
            "configure terminal",
            "router ospf",
            f"ospf router-id {rid}",
            "exit",
            "interface eth2",
            "ip ospf network point-to-point",
            "ip ospf hello-interval 1",
            "ip ospf dead-interval 4",
            "ip ospf area 0.0.0.0",
            "end",
        )
    carrier = lab.engines["y"]

    def ospf_full():
        return "Full" in carrier.vty("ospfd", "show ip ospf neighbor").stdout

    wait(ospf_full, 15)
    # 原候选与基线均允许发布，暂停管理进程才能证明 TCP 通道由内核独立到期。
    removed = hosts(2, 2)[1]
    peers = config["protocols"]["nodes"]["A"]["bgp"]["neighbors"]
    peers[:] = [p for p in peers if p["address"] != removed]
    v = lab.commit(config, "session-deadline", 18)
    for chain in ("bgpin", "bgpout"):
        assert (
            removed
            in run(
                "ip",
                "netns",
                "exec",
                lab.names["a"],
                "nft",
                "list",
                "chain",
                "inet",
                "routeros_ha",
                chain,
            ).stdout
        )
    deadline = lab.status_of("a")["deadline_ms"] / 1000

    def timed_set():
        raw = run(
            "ip",
            "netns",
            "exec",
            lab.names["a"],
            "nft",
            "-j",
            "list",
            "set",
            "inet",
            "routeros_ha",
            f"v{v}",
        ).stdout
        return next(r["set"] for r in json.loads(raw)["nftables"] if "set" in r)

    os.kill(lab.nodes["a"].pid, signal.SIGSTOP)
    try:
        # 确保观察的是本次配置重建的会话，而非上一条在对端尚未超时的路径。
        while time.time() < deadline - 4:
            time.sleep(0.05)
        assert published(lab, 31), ("candidate missing before deadline", timed_set())
        for j, peer in enumerate(hosts(1, 31)):
            obs = json.loads(
                lab.engines["y"].vty("bgpd", f"show bgp neighbors {peer} json").stdout
            )[peer]
            hold = obs["bgpTimerHoldTimeMsecs"] / 1000
            assert 0 < hold <= 3 and obs["bgpState"] == "Established", obs
            print("negotiation", peer, hold, obs.get("gracefulRestartInfo"), flush=True)
        wait(lambda: not timed_set().get("elem"), 8)
        blocked = time.time()
        wait(lambda: not any(visible(lab, "y", 31, j) for j in (0, 1)), hold + 3)
        print(
            "candidate deadline",
            deadline,
            "local expiry observed",
            blocked,
            "carrier withdrawal observed",
            time.time(),
            flush=True,
        )
        assert ospf_full()
        # 未登记的对端仍能连到同一 bgpd 的监听端口，两族分别实测 TCP 握手。
        for j, addr in enumerate(hosts(1, 88)):
            carrier.ip(
                "addr",
                "add",
                addr + ("/128" if j else "/32"),
                "dev",
                "eth2",
                *(["nodad"] if j else []),
            )
            run(
                "ip",
                "netns",
                "exec",
                carrier.ns,
                "python3",
                "-c",
                "import socket,sys; "
                "socket.create_connection((sys.argv[1],179),2,(sys.argv[2],0)).close()",
                hosts(1, 31)[j],
                addr,
            )
        assert lab.engines["a"].processes["bgpd"].poll() is None
        assert not any(visible(lab, "z", 31, j) for j in (0, 1))
    finally:
        os.kill(lab.nodes["a"].pid, signal.SIGCONT)
    wait(lambda: published(lab, 31), 45)
    verify_service(lab)
    cleared = lab.commit(
        {"protocols": {"format": 1, "nodes": {"A": {"bgp": {}}, "B": {"bgp": {}}}}},
        "clear-both",
        30,
    )
    lab.confirm(cleared)
    assert all(lab.status_of(n)["bgp_state"] is None for n in "ab")
    history(lab)


def ebgp_takeover(lab):
    config, v = enabled(lab)
    verify_service(lab)
    lab.pin(2)
    lab.probes(False)
    lab.pin(1)
    # 候选仅删除 B 的一路入站许可，跨任期仍沿用原期限。
    config["protocols"]["nodes"]["B"]["bgp"]["neighbors"][-1]["import"] = []
    pending = lab.commit(config, "takeover-window", 24)
    deadline = lab.status_of("a")["deadline_ms"]
    wait(lambda: published(lab, 31), 12)
    os.kill(lab.nodes["a"].pid, signal.SIGSTOP)
    try:
        lab.promote("B", 2)
        print("old owner fenced, new term", lab.status(), time.time(), flush=True)
        lab.pin(2)
        wait(lambda: lab.status_of("b")["current_version"] == pending, 12)
        assert lab.status_of("b")["deadline_ms"] == deadline
        view = json.loads(
            lab.call("b", "protocols", "show", "bgp", "neighbor", hosts(2, 2)[1]).stdout
        )
        assert view["configured"]["import"] == [] and view["version"] == pending
        wait(
            lambda: published(lab, 32)
            and not any(visible(lab, "y", 31, j) for j in (0, 1)),
            20,
        )
        verify_service(lab)
        print("new-owner dual-stack return path verified", time.time(), flush=True)
        lab.cli("ha", "rejoin", "--node", "A")
        assert not any(visible(lab, "y", 31, j) for j in (0, 1))
    finally:
        os.kill(lab.nodes["a"].pid, signal.SIGCONT)
    wait(lambda: lab.status_of("b")["current_version"] == v, 35)
    wait(lambda: published(lab, 32), 40)
    assert not any(visible(lab, "z", h, j) for h in (31, 32) for j in (0, 1))
    verify_service(lab)
    view = json.loads(
        lab.call("b", "protocols", "show", "bgp", "neighbor", hosts(2, 2)[1]).stdout
    )
    assert view["configured"]["import"] == ["::/0"] and view["version"] == v
    # 已确认正文的正常换任单独验收，路径与上一次候选换任分别观测。
    lab.promote("A", 3)
    lab.pin(1)
    wait(
        lambda: published(lab, 31)
        and not any(visible(lab, "y", 32, j) for j in (0, 1)),
        35,
    )
    verify_service(lab)
    history(lab)
