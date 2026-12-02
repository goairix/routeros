"""隔离的企业与两家运营商，分别核验线路上实际收到的 BGP 路由。"""
import contextlib
import json
from pathlib import Path
import sys
from updates import events
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ospf"))
import lab as standalone_lab
from lab import Router, run, wait  # noqa: E402


def link(left, right, index):
    dev = f"wan{index}"
    run("ip", "link", "add", "cust", "type", "veth", "peer", "name", "carrier")
    for old, router, n in (("cust", left, 1), ("carrier", right, 2)):
        run("ip", "link", "set", "dev", old, "netns", router.ns)
        router.ip("link", "set", "dev", old, "name", dev)
        router.ip("link", "set", dev, "up")
        router.ip("addr", "add", f"10.81.{index}.{n}/24", "dev", dev)
        router.ip("addr", "add", f"fd81:{index}::{n}/64", "dev", dev, "nodad")


def hosts(index, n):
    return [f"10.81.{index}.{n}", f"fd81:{index}::{n}"]


def bgp(router, *commands):
    return router.vty("bgpd", "configure terminal", *commands, "end")


def setup(root, stack):
    customer, a, b = (Router(root, n, stack) for n in "cab")
    for index, provider in enumerate((a, b), 1):
        link(customer, provider, index)
    customer.ip("link", "add", "lan0", "type", "dummy")
    customer.ip("link", "set", "lan0", "up")
    customer.ip("addr", "add", "192.0.2.1/24", "dev", "lan0")
    customer.ip("addr", "add", "fd81:ca::1/64", "dev", "lan0", "nodad")
    for r in (customer, a, b):
        r.daemon("zebra")
        r.daemon("bgpd")
    for i, r in enumerate((a, b), 1):
        peering = []
        for host in hosts(i, 1):
            peering += [
                f"neighbor {host} remote-as 65010",
                f"neighbor {host} timers 1 3",
            ]
        bgp(
            r,
            f"router bgp {65020+i}",
            f"bgp router-id 192.0.2.{10+i}",
            "no bgp default ipv4-unicast",
            "no bgp ebgp-requires-policy",
            *peering,
            "address-family ipv4 unicast",
            f"neighbor {hosts(i,1)[0]} activate",
            "exit-address-family",
            "address-family ipv6 unicast",
            f"neighbor {hosts(i,1)[1]} activate",
        )
    return customer, a, b


def learned(r, prefix, peer):
    family = "ipv6" if ":" in prefix else "ipv4"
    result = json.loads(
        r.vty("bgpd", f"show bgp {family} unicast {prefix} json").stdout
    )
    return any(p.get("peer", {}).get("peerId") == peer for p in result.get("paths", []))


def exercise(root, stack, product):
    c, a, b = setup(root, stack)
    prefixes = ["198.51.100.0/24", "2001:db8:81::/48"]
    business = ("198.51.100.8", "2001:db8:81::8")
    services = ("203.0.113.8", "2001:db8:90::8")
    defaults = ("0.0.0.0/0", "::/0")
    allowed = ("203.0.113.0/24", "2001:db8:90::/48")
    denied = ("198.18.0.0/15", "2001:db8:91::/48")
    longer = ("203.0.113.0/25", "2001:db8:90::/49")
    if product:
        customer = Router(root, "endpoint", stack)
        c.ip("link", "del", "lan0")
        c.ip("link", "add", "lan0", "type", "veth", "peer", "name", "client0")
        c.ip("link", "set", "client0", "netns", customer.ns)
        for dev, r in [("lan0", c), ("client0", customer)]:
            r.ip("link", "set", dev, "up")
        for n, (gw, host, mask) in enumerate(
            [("192.0.2.1", "192.0.2.2", 24), ("fd81:ca::1", "fd81:ca::2", 64)]
        ):
            flags = ["nodad"] if n else []
            c.ip("addr", "add", f"{gw}/{mask}", "dev", "lan0", *flags)
            customer.ip("addr", "add", f"{host}/{mask}", "dev", "client0", *flags)
            customer.ip(
                "addr",
                "add",
                business[n] + ("/128" if n else "/32"),
                "dev",
                "lo",
                *flags,
            )
            customer.ip("route", "add", "default", "via", gw)
            a.ip(
                "addr",
                "add",
                services[n] + ("/128" if n else "/32"),
                "dev",
                "lo",
                *flags,
            )
            for p in (defaults[n], allowed[n], denied[n], longer[n]):
                a.ip("route", "add", "blackhole", p)
                bgp(
                    a,
                    "router bgp 65021",
                    f"address-family {'ipv6' if n else 'ipv4'} unicast",
                    f"network {p}",
                )
        for r in (a, b):
            bgp(r, f"dump bgp updates {r.frr/'received.mrt'}")
        run(
            "ip",
            "netns",
            "exec",
            c.ns,
            "sh",
            "-ec",
            "mount -t proc proc /proc; echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding",
        )

        def probe(n, check=True):
            for r, src, dst in [
                (customer, business[n], services[n]),
                (a, services[n], business[n]),
            ]:
                reply = run(
                    "ip",
                    "netns",
                    "exec",
                    r.ns,
                    "ping",
                    "-c",
                    "1",
                    "-W",
                    "2",
                    "-I",
                    src,
                    dst,
                    check=False,
                )
                if reply.returncode and not check:
                    return False
                if reply.returncode:
                    for router in (c, a):
                        print(
                            router.ns,
                            router.ip("-6" if n else "-4", "route", "show").stdout,
                            flush=True,
                        )
                    raise AssertionError(reply.stdout)
            return True

    for prefix, via in zip(prefixes, ("192.0.2.2", "fd81:ca::2")):
        c.ip("route", "add", prefix, "via", via, "dev", "lan0", "proto", "static")
    # 运营商 B 始终提供相同前缀，检验企业路径消失后不会转告给 A。
    for fam, prefix in zip(("ipv4", "ipv6"), prefixes):
        b.ip("route", "add", "blackhole", prefix)
        bgp(b, "router bgp 65022", f"address-family {fam} unicast", f"network {prefix}")
    case = {"local_as": 65010, "router_id": "192.0.2.30", "neighbors": []}
    for i in (1, 2):
        for host, p in zip(hosts(i, 2), prefixes):
            case["neighbors"].append(
                dict(
                    address=host,
                    remote_as=65020 + i,
                    **{
                        "import": [p] if i == 2 else [],
                        "export": [p] if i == 1 else [],
                    },
                )
            )
    # 此阶段仅验证生成的 FRR 策略；真实产品 CLI 提交在事务用例单独验证。
    if product:
        for n, neighbor in enumerate(case["neighbors"][:2]):
            neighbor["import"] = [defaults[n], allowed[n]]
        c.serve()
        config = {"protocols": {"format": 1, "nodes": {"local": {"bgp": case}}}}
        version = json.loads(c.commit(config, 30).stdout)["pending_id"]
        c.cli("confirm", str(version))
    else:
        commands = json.load(sys.stdin)
        assert commands["instance"] == case
        bgp(c, *commands["commands"])
    for p, peer in zip(prefixes, hosts(1, 1)):
        wait(lambda: learned(a, p, peer), 40)
    for p, peer in zip(prefixes, hosts(2, 2)):
        wait(lambda: learned(c, p, peer), 40)
    if product:
        for n, peer in enumerate(hosts(1, 2)):
            wait(
                lambda: learned(c, defaults[n], peer) and learned(c, allowed[n], peer),
                30,
            )
            assert not learned(c, denied[n], peer) and not learned(c, longer[n], peer)
            vr = json.loads(
                c.cli("protocols", "show", "bgp", "neighbor", peer, services[n]).stdout
            )
            assert vr["kernel"][0]["dev"] == "wan1"
            probe(n)
        # 只撤销 IPv6 出站清单，IPv4 原有路径在整个确认窗口内仍可双向使用。
        c.cli(
            "shell",
            input=f"configure\ndelete protocols bgp neighbor {hosts(1,2)[1]} export {prefixes[1]}\ncommit --confirm-within 9s\n",
        )
        wait(lambda: not learned(a, prefixes[1], hosts(1, 1)[1]), 8)
        while not learned(a, prefixes[1], hosts(1, 1)[1]):
            probe(0)
            if json.loads(c.cli("status").stdout)["pending_id"] is None:
                break
            time.sleep(0.15)
        wait(lambda: learned(a, prefixes[1], hosts(1, 1)[1]), 15)
        wait(lambda: probe(1, False), 15)
    for p in prefixes:
        c.ip("route", "del", p, "dev", "lan0")
    for p, peer in zip(prefixes, hosts(1, 1)):
        wait(lambda: not learned(a, p, peer), 30)
    for p in prefixes:
        c.ip("route", "add", "blackhole", p, "proto", "static")
    # 等本机 zebra 收到两条丢弃路由，排除未处理路由变更导致的假阳性。
    for p in prefixes:
        cmd = ("show ipv6 route " if ":" in p else "show ip route ") + p + " json"
        wait(lambda: "blackhole" in c.vty("zebra", cmd).stdout)
    time.sleep(2)
    for p, peer in zip(prefixes, hosts(1, 1)):
        assert not learned(a, p, peer), ("exported blackhole", p)

    for p, gw in zip(prefixes, hosts(2, 2)):
        c.ip("route", "replace", p, "via", gw, "dev", "wan2", "proto", "static")
    # 精确静态路由也可能指回运营商，不能当成企业网段起源。
    time.sleep(3)
    for p, peer in zip(prefixes, hosts(1, 1)):
        assert not learned(a, p, peer), ("exported carrier-facing static", p)

    if product:
        for n, p in enumerate(prefixes):
            assert learned(c, p, hosts(2, 2)[n])
            c.ip(
                "route",
                "replace",
                p,
                "via",
                ("192.0.2.2", "fd81:ca::2")[n],
                "dev",
                "lan0",
                "proto",
                "static",
            )
            wait(lambda: learned(a, p, hosts(1, 1)[n]), 30)
            wait(lambda: probe(n, False), 15)
        for i, r in enumerate((a, b), 1):
            bgp(r, "no dump bgp updates")
            received = events(r.frr / "received.mrt")
            for n, peer in enumerate(hosts(i, 1)):
                trace = [
                    (direction, p) for _, src, direction, p in received if src == peer
                ]
                if i == 1:
                    p = prefixes[n]
                    assert set(trace) == {("announce", p), ("withdraw", p)}, trace
                    assert trace[0] == trace[-1] == ("announce", p), trace
                else:
                    assert not trace, trace
            print("carrier", i, "UPDATE history", received, flush=True)


def policy(root, stack):
    exercise(root, stack, False)


def forwarding(root, stack):
    exercise(root, stack, True)


def transaction(root, stack):
    c, a, b = setup(root, stack)
    c.serve()
    instance = {
        "local_as": 65010,
        "router_id": "192.0.2.30",
        "neighbors": [
            {
                "address": "10.81.1.2",
                "remote_as": 65021,
                "import": ["0.0.0.0/0"],
                "export": ["192.0.2.0/24"],
            }
        ],
    }
    config = {"protocols": {"format": 1, "nodes": {"local": {"bgp": instance}}}}
    c.commit(config, 3)
    standalone_lab.stop(c.processes["routeros"])
    c.serve()
    wait(lambda: json.loads(c.cli("status").stdout)["pending_id"] is None)
    assert "router bgp" not in c.running("bgpd")
    version = json.loads(c.commit(config, 30).stdout)["pending_id"]
    c.cli("confirm", str(version))
    standalone_lab.stop(c.processes["bgpd"])
    c.daemon("bgpd")
    wait(lambda: "router bgp 65010" in c.running("bgpd"))
    wait(lambda: learned(a, "192.0.2.0/24", "10.81.1.1"), 30)
    # 文件创建的实例能够经 shell 编辑，限时回滚后恢复原有的通告。
    query = ("protocols", "show", "bgp", "neighbor", "10.81.1.2")
    view = json.loads(c.cli(*query, "10.81.1.2").stdout)
    assert view["version"] == version and view["publish_permitted"]
    assert "192.0.2.0/24" in view["advertised"]["advertisedRoutes"]
    assert view["kernel"][0]["dev"] == "wan1"
    c.cli(
        "shell",
        input="configure\ndelete protocols bgp neighbor 10.81.1.2 export 192.0.2.0/24\ncompare\ncommit --confirm-within 10s\n",
    )
    wait(lambda: not learned(a, "192.0.2.0/24", "10.81.1.1"), 8)
    wait(lambda: learned(a, "192.0.2.0/24", "10.81.1.1"), 20)
    bgp(c, "router bgp 65010", "bgp router-id 192.0.2.99")
    assert c.commit(config, check=False).returncode
    assert "bgp router-id 192.0.2.99" in c.running("bgpd")


if __name__ == "__main__":
    standalone_lab.CLI = sys.argv[2]
    with contextlib.ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        root.chmod(0o755)
        globals()[sys.argv[1]](root, stack)
