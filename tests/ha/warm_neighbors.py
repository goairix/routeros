"""在已有动态邻居缓存的 LAN/WAN 端点上测量双栈 UDP 连续性。"""

import json
import os
import select
import socket
import struct
import subprocess
import sys
import time


# 每个方向独立按 20 ms 发送，报文携带序号和本机单调时钟的发送时间（纳秒）。
PERIOD_NS = 20_000_000
PACKET = struct.Struct("!QQ")
PORT = 31337
FAMILIES = {"v4": socket.AF_INET, "v6": socket.AF_INET6}


def host(net, family, number):
    return f"10.31.{net}.{number}" if family == "v4" else f"fd42:{net}::{number}"


def endpoint(net, family):
    """整个换任保留同一 UDP 套接字，仅接受固定对端地址和端口发来的测量报文。"""
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("isolated endpoint namespace required")
    peer = (host(3 - net, family, 2), PORT)
    with socket.socket(FAMILIES[family], socket.SOCK_DGRAM) as sock:
        sock.bind((host(net, family, 2), PORT))
        due = time.monotonic_ns()
        seq = 0
        while True:
            now = time.monotonic_ns()
            if now >= due:
                sock.sendto(PACKET.pack(seq, now), peer)
                seq += 1
                due = now + PERIOD_NS
            timeout = max(0, due - time.monotonic_ns()) / 1e9
            readable, _, _ = select.select([sock], [], [], timeout)
            if readable:
                data, sender = sock.recvfrom(128)
                received = time.monotonic_ns()
                if sender[:2] == peer and len(data) == PACKET.size:
                    print(*PACKET.unpack(data), received, flush=True)


def first_stable(samples, since):
    """返回连续五个新鲜、序号连续报文中的首个。排除故障前发出或积压后才交付的报文。"""
    streak = []
    for seq, sent, received in samples:
        if sent < since or not 0 <= received - sent <= 5 * PERIOD_NS:
            streak.clear()
            continue
        if streak and (
            seq != streak[-1][0] + 1 or received - streak[-1][1] > 5 * PERIOD_NS
        ):
            streak.clear()
        streak.append((seq, received))
        if len(streak) == 5:
            return streak[0][1]
    return None


def deliveries(probes, since, seconds, *, baseline=False):
    """读取业务端接收日志。达到观察上限时列出尚未恢复的方向。"""
    end = time.monotonic() + seconds
    while True:
        result = {}
        missing = []
        for key, (process, path) in probes.items():
            assert process.poll() is None, f"{key} probe exited: {process.returncode}"
            # 子进程仍会追加记录，只消费已经换行的完整行。
            samples = [
                tuple(map(int, row.split()))
                for row in path.read_text().split("\n")[:-1]
            ]
            first = first_stable(samples, since)
            result[key] = (first, samples)
            if first is None:
                missing.append(key)
        if not missing:
            return result
        if time.monotonic() >= end:
            if baseline:
                raise TimeoutError(f"no stable baseline within {seconds}s: {missing}")
            return result
        time.sleep(0.1)


def warm_neighbor_forwarding_after_takeover(lab):
    """验证业务自然恢复并输出一秒目标判定，覆盖两侧 VIP、两个协议栈和两个方向。"""
    # 业务端也直接运行本文件，只有协调测试的进程使用夹具的命令行参数。
    from route_lab import wait

    vips = [
        {
            "dev": f"eth{net}",
            "cidr": host(net, family, 99) + ("/24" if family == "v4" else "/64"),
        }
        for net in (1, 2)
        for family in FAMILIES
    ]
    version = lab.commit(
        {"interface_addresses": {"format": 1, "nodes": {}, "virtual": vips}},
        "warm-vips",
    )
    lab.confirm(version)
    probes = {}
    for net, node in enumerate("xy", 1):
        for family in FAMILIES:
            dev = f"eth{net}"
            vip = host(net, family, 99)
            # 替换夹具网段的下一跳。IPv6 在 VIP 邻居失效时可能跳过更具体的路由，
            # 故不能保留同一业务目的地经旧网关的备用路径。
            network = f"10.31.{3-net}.0/24" if family == "v4" else f"fd42:{3-net}::/64"
            lab.ip(node, "route", "replace", network, "via", vip, "dev", dev)
            key = f"{'wan_to_lan' if net == 1 else 'lan_to_wan'}_{family}"
            path = lab.root / (key + ".log")
            with path.open("w") as out:
                p = subprocess.Popen(
                    [
                        "ip",
                        "netns",
                        "exec",
                        lab.names[node],
                        sys.executable,
                        "-B",
                        __file__,
                        str(net),
                        family,
                    ],
                    stdout=out,
                )
            lab.stack.callback(lab.stop, p)
            probes[key] = (p, path)

    def neighbors(owner=None):
        states = {}
        for net, node in enumerate("xy", 1):
            for family in FAMILIES:
                vip = host(net, family, 99)
                rows = json.loads(
                    lab.ip(
                        node, "-j", "neigh", "show", "to", vip, "dev", f"eth{net}"
                    ).stdout
                )
                if owner is not None:
                    peer = host(3 - net, family, 2)
                    route = json.loads(lab.ip(node, "-j", "route", "get", peer).stdout)[
                        0
                    ]
                    assert (route.get("gateway"), route.get("dev")) == (
                        vip,
                        f"eth{net}",
                    ), (node, peer, route)
                    assert len(rows) == 1 and rows[0].get("lladdr") == lab.mac(
                        net, owner
                    ), (node, vip, rows)
                    assert rows[0].get("state") and set(rows[0]["state"]) <= {
                        "REACHABLE",
                        "STALE",
                        "DELAY",
                        "PROBE",
                    }, (node, vip, rows)
                states[f"{node}_{family}"] = rows
        return states

    deliveries(probes, time.monotonic_ns(), 10, baseline=True)
    before = neighbors(1)
    fault = time.monotonic_ns()
    lab.stop(lab.nodes["a"])
    lab.promote("B", 2)
    # 旧主外侧隔离已完成。只用此后发出的报文认定业务经新主恢复。
    promoted = time.monotonic_ns()

    def open_on_b():
        status = lab.status_of("b")
        return status["gate"] == "open" and status["current_version"] == version

    wait(open_on_b)
    opened = time.monotonic_ns()
    at_open = neighbors()
    results = deliveries(probes, promoted, 90)
    recovered = all(first is not None for first, _ in results.values())
    after = neighbors(2 if recovered else None)
    flows = {}
    for key, (first, samples) in results.items():
        if first is None:
            flows[key] = {
                "recovery_ms": None,
                "received_since_promotion": sum(
                    sent >= promoted for _, sent, _ in samples
                ),
            }
            continue
        last_before = max(rx for _, _, rx in samples if rx < fault)
        receipts = [last_before] + [rx for _, _, rx in samples if fault <= rx <= first]
        gap = max(b - a for a, b in zip(receipts, receipts[1:]))
        flows[key] = {
            "recovery_ms": (first - fault) / 1e6,
            "max_receive_gap_ms": gap / 1e6,
        }
    within_one_second = recovered and all(
        flow["recovery_ms"] <= 1000 for flow in flows.values()
    )
    print(
        "warm_neighbors",
        json.dumps(
            {
                "promotion_ack_ms": (promoted - fault) / 1e6,
                "gate_observed_ms": (opened - fault) / 1e6,
                "before": before,
                "at_open": at_open,
                "after": after,
                "flows": flows,
                "within_one_second": within_one_second,
            },
            sort_keys=True,
        ),
        flush=True,
    )

    assert recovered, flows
    if os.environ.get("ROUTEROS_HA_REQUIRE_ONE_SECOND") == "1":
        assert within_one_second, f"one-second target missed: {flows}"


if __name__ == "__main__":
    endpoint(int(sys.argv[1]), sys.argv[2])
