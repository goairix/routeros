"""在现有双机隔离端口上验证真实 FRR 邻接、动态业务路由和换任回滚。"""
import json
from pathlib import Path
import sys
import tempfile

from route_lab import Routers, wait
from messages import exchange, json_frame

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ospf"))
from lab import Router, wait as converge  # noqa: E402


class OspfRouters(Routers):
    def __init__(self, stack, seed):
        self.frr_root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.frr_root.chmod(0o755)
        self.engines = {}

        def prepare(lab):
            seed(lab)
            for n, host in zip("aby", (31, 32, 2)):
                r = Router(self.frr_root, n, stack, lab.names[n])
                self.engines[n] = r
                if n != "y":
                    # OSPFv2 用各自的主地址发 Hello，原网关仍作为受隔离的业务地址。
                    r.ip("addr", "del", "10.31.2.1/24", "dev", "eth2")
                    r.ip("addr", "add", f"10.31.2.{host}/24", "dev", "eth2")
                    r.ip("addr", "add", "10.31.2.1/24", "dev", "eth2")
                for name in ("zebra", "ospfd", "ospf6d"):
                    r.daemon(name)

        super().__init__(stack, prepare)

    def node_env(self, n):
        return self.engines[n].env


def ospf_takeover_and_rollback(lab):
    from cluster_lab import candidate_probes

    y = lab.engines["y"]
    y.ip("link", "add", "svc0", "type", "dummy")
    y.ip("link", "set", "svc0", "up")
    for addr in ("198.51.100.7/32", "2001:db8:9::7/128"):
        y.ip("addr", "del", addr, "dev", "eth2")
        y.ip("addr", "add", addr, "dev", "svc0")
    for daemon, root, rid, enable in (
        ("ospfd", "router ospf", "ospf router-id", "ip ospf"),
        ("ospf6d", "router ospf6", "ospf6 router-id", "ipv6 ospf6"),
    ):
        y.vty(
            daemon,
            "configure terminal",
            root,
            f"{rid} 192.0.2.3",
            "exit",
            "interface eth2",
            f"{enable} area 0.0.0.0",
            "exit",
            "interface svc0",
            f"{enable} area 0.0.0.0",
            f"{enable} passive",
            "end",
        )

    def instance(host):
        return {
            "router_id": f"192.0.2.{host}",
            "interfaces": [{"dev": "eth2", "area": "0.0.0.0"}],
        }

    nodes = {
        n: {p: instance(h) for p in ("ospf", "ospfv3")} for n, h in (("A", 1), ("B", 2))
    }
    config = {"protocols": {"format": 1, "nodes": nodes}}
    # 备机后端不可用时，主机不允许安装候选，修复后再按原配置提交。
    for n in "aby":
        r = lab.engines[n]
        converge(
            lambda: any(
                row.get("scope") == "link" and not row.get("tentative")
                for row in json.loads(
                    r.ip("-j", "-6", "addr", "show", "dev", "eth2").stdout
                )[0]["addr_info"]
            ),
            10,
        )
    b = lab.engines["b"]
    lab.stop(b.processes["ospf6d"])
    refusal = lab.commit(config, "ospf-peer-down", ok=False)
    assert "ospf6d" in refusal or "B:" in refusal, refusal
    assert "router-id" not in lab.engines["a"].running("ospfd")
    b.daemon("ospf6d")
    version = lab.commit(config, "ospf-enable", 30)
    lab.confirm(version)
    targets = {"ospf": "198.51.100.7", "ospfv3": "2001:db8:9::7"}

    def learned(n):
        for p, host in targets.items():
            route = lab.ip(
                n,
                "-4" if p == "ospf" else "-6",
                "route",
                "show",
                "exact",
                host + ("/32" if p == "ospf" else "/128"),
            ).stdout
            if "proto ospf" not in route:
                return False
        return True

    converge(lambda: all(learned(n) for n in "ab"), 100)
    for n in "ab":
        for p, host in targets.items():
            v = json.loads(lab.call(n, "protocols", "show", p, host).stdout)
            assert v["version"] == version and v["kernel"][0]["dev"] == "eth2"
            assert "full" in json.dumps(v["neighbor"]).lower()
    candidate_probes(lab, True)
    lab.pin(2)
    candidate_probes(lab, False)
    lab.pin(1)
    # 保存原任期草稿；新主收到它时必须拒绝。
    stale = json.loads(
        exchange(lab.root / "a" / "control.sock", json_frame("edit_all"))
    )["Ok"]
    cfg = {"protocols": {"format": 1, "nodes": {"B": {"ospfv3": {}}}}}
    pending = lab.commit(cfg, "ospf-window", 16)
    deadline = lab.status_of("a")["deadline_ms"]
    lab.promote("B", 2)
    lab.pin(2)
    wait(lambda: lab.status_of("b")["current_version"] == pending)
    assert lab.status_of("b")["deadline_ms"] == deadline
    assert "router-id" not in b.running("ospf6d")
    assert "router-id" in b.running("ospfd")
    lab.pin(1)
    lab.probes(False)
    lab.pin(2)
    converge(lambda: lab.status_of("b")["current_version"] == version, 30)
    denied = exchange(
        lab.root / "b" / "control.sock",
        json_frame(
            {"commit_routes": {"draft": stale, "request": "ospf-stale", "seconds": 20}}
        ),
    )
    assert "stale" in str(denied).lower(), denied
    converge(lambda: learned("b"), 100)
    candidate_probes(lab, True)
